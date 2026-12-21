"""The Temporal submitter against a fake client: no server, no network.

``FakeWorkflowClient`` records the calls the submitter makes. ``TemporalWorkflowClient`` is
checked against a recording stub of the SDK's client, so what is shown is the arguments it
passes, not what a server does with them.
"""

from __future__ import annotations

import dataclasses
import json
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest
from temporalio.client import Client, WorkflowExecutionStatus
from temporalio.common import WorkflowIDConflictPolicy, WorkflowIDReusePolicy
from temporalio.exceptions import ApplicationError, WorkflowAlreadyStartedError
from temporalio.service import RPCError, RPCStatusCode

from crossguard_api.github_port import Refusal, ReviewRefusedError
from crossguard_api.reconciler import reconcile_once
from crossguard_api.state import AttemptStatus, MemoryStateStore
from crossguard_api.testing import FakeServiceGitHub
from crossguard_pipeline import PullRequestLocator, PullRequestRef
from crossguard_worker import codec
from crossguard_worker.activities import MAX_ATTEMPTS
from crossguard_worker.messages import (
    QUEUE_NAMES,
    WORKFLOW_NAME,
    ReviewWorkflowInput,
    StageCall,
    StageResult,
)
from crossguard_worker.refs import MemoryContentStore
from crossguard_worker.submitter import (
    DuplicateRun,
    LoopThread,
    TemporalSubmitter,
    TemporalWorkflowClient,
)
from crossguard_worker.testing import (
    FakeWorkflowClient,
    SeededReview,
    StartedWorkflow,
    seeded_review,
)

MARKER = "marker-4c0d19"
OTHER_HEAD = "d" * 40


class RecordingState(MemoryStateStore):
    """A memory state store that remembers how each attempt ended."""

    def __init__(self, log: list[str] | None = None) -> None:
        super().__init__()
        self.ended: list[tuple[str, AttemptStatus]] = []
        self._log = log

    def end_attempt(self, run_id: str, status: AttemptStatus) -> bool:
        ended = super().end_attempt(run_id, status)
        if ended:
            self.ended.append((run_id, status))
            if self._log is not None:
                self._log.append(f"end:{run_id}:{status.value}")
        return ended


@dataclass
class Harness:
    submitter: TemporalSubmitter
    client: FakeWorkflowClient
    state: RecordingState
    store: MemoryContentStore
    github: FakeServiceGitHub
    pr: PullRequestRef
    blobs: dict[str, tuple[str, str]] = field(default_factory=lambda: dict[str, tuple[str, str]]())


@pytest.fixture
def loop() -> Iterator[LoopThread]:
    thread = LoopThread()
    yield thread
    thread.stop()


def harness(
    loop: LoopThread, pr: PullRequestRef, client: FakeWorkflowClient | None = None
) -> Harness:
    github = FakeServiceGitHub()
    github.add_pull_request(pr)
    fake = FakeWorkflowClient() if client is None else client
    state = RecordingState(fake.calls)  # one log: client calls and attempt ends, in order
    blobs: dict[str, tuple[str, str]] = {}
    store = MemoryContentStore(blobs)
    return Harness(
        TemporalSubmitter(fake, github, state, store, loop=loop),
        fake,
        state,
        store,
        github,
        pr,
        blobs,
    )


@pytest.fixture
def pr(tmp_path: Path) -> PullRequestRef:
    return seeded_review(tmp_path, marker=MARKER).pr


def run_id(pr: PullRequestRef, attempt: int) -> str:
    return dataclasses.replace(pr, attempt=attempt).run_id


# ---------------------------------------------------------------- the tracer


def test_a_submitted_trigger_starts_one_digest_only_workflow_whose_prepare_makes_a_check_run(
    tmp_path: Path, loop: LoopThread
) -> None:
    seeded: SeededReview = seeded_review(tmp_path, marker=MARKER)
    seeded.state.end_attempt(seeded.run_id, AttemptStatus.COMPLETED)
    client = FakeWorkflowClient()
    submitter = TemporalSubmitter(client, seeded.github, seeded.state, seeded.store, loop=loop)

    submitted = submitter.submit(seeded.pr)

    assert submitted == run_id(seeded.pr, 2)
    assert list(client.started) == [submitted]
    started = client.started[submitted]
    assert started.review.run_id == submitted
    assert started.task_queue == QUEUE_NAMES["github"]
    assert started.execution_timeout == timedelta(seconds=1020)
    loaded = codec.load("pr", seeded.store.get(started.review.trigger_ref))
    assert isinstance(loaded, PullRequestRef)
    assert loaded == dataclasses.replace(seeded.pr, attempt=2)

    # the github worker's prepare turns that input into an in-progress Check Run
    result = seeded.activities["github"].prepare(
        StageCall(submitted, "prepare", {"trigger": started.review.trigger_ref})
    )
    assert result.status == "completed"
    assert len(seeded.github.in_progress) == 1


def test_the_pull_request_text_is_in_the_store_and_in_no_workflow_input(
    tmp_path: Path, loop: LoopThread
) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    client = FakeWorkflowClient()
    submitter = TemporalSubmitter(client, seeded.github, seeded.state, seeded.store, loop=loop)
    submitter.submit(seeded.pr)
    (started,) = client.started.values()
    serialised = json.dumps(dataclasses.asdict(started.review))
    assert MARKER not in serialised
    # positive control: the marker does reach the store, so its absence above means something
    assert any(MARKER in body for _, body in seeded.blobs.values())
    assert MARKER in seeded.store.get(started.review.trigger_ref)


# ---------------------------------------------------------------- superseding


def test_a_new_head_cancels_the_running_attempt_before_starting_the_next(
    loop: LoopThread, pr: PullRequestRef
) -> None:
    h = harness(loop, pr)
    first = h.submitter.submit(pr)
    second = h.submitter.submit(dataclasses.replace(pr, head_sha=OTHER_HEAD))
    # the old attempt is asked to cancel and ended superseded before the new workflow starts
    assert h.client.calls == [
        f"start:{first}",
        f"is_running:{first}",
        f"cancel:{first}",
        f"end:{first}:superseded",
        f"start:{second}",
    ]
    assert first != second
    assert [row.run_id for row in h.state.in_flight(pr.repo, pr.pr_number)] == [second]


def test_a_stage_of_the_superseded_attempt_that_starts_later_touches_nothing(
    tmp_path: Path, loop: LoopThread
) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    seeded.state.end_attempt(seeded.run_id, AttemptStatus.COMPLETED)
    client = FakeWorkflowClient()
    submitter = TemporalSubmitter(client, seeded.github, seeded.state, seeded.store, loop=loop)
    first = submitter.submit(seeded.pr)
    submitter.submit(seeded.pr)  # a re-run: supersedes the first
    stale = seeded.activities["scan"].scan(StageCall(first, "scan", {"context": "0" * 64}))
    assert stale.status == "superseded"
    assert not seeded.checkouts_root.exists()
    # and the old attempt's finish, which still runs, is idempotent over the ended row
    done = seeded.activities["github"].finish(StageResult(first, "scan", None, "superseded"))
    assert done.status == "superseded"


def test_an_attempt_whose_workflow_is_not_running_is_ended_superseded_without_a_cancel(
    loop: LoopThread, pr: PullRequestRef
) -> None:
    h = harness(loop, pr)
    first = h.submitter.submit(pr)
    h.client.running.clear()
    second = h.submitter.submit(dataclasses.replace(pr, head_sha=OTHER_HEAD))
    assert f"cancel:{first}" not in h.client.calls
    assert h.state.ended == [(first, AttemptStatus.SUPERSEDED)]
    assert [row.run_id for row in h.state.in_flight(pr.repo, pr.pr_number)] == [second]


def test_a_locator_is_resolved_through_the_github_client(
    loop: LoopThread, pr: PullRequestRef
) -> None:
    h = harness(loop, pr)
    locator = PullRequestLocator.for_reconciler(
        repo=pr.repo,
        repo_id=pr.repo_id,
        pr_number=pr.pr_number,
        installation_id=None,
        head_sha=pr.head_sha,
    )
    submitted = h.submitter.submit(locator)
    assert submitted == run_id(pr, 1)
    assert list(h.client.started) == [submitted]


# ---------------------------------------------------------------- failures


def test_a_duplicate_workflow_id_is_refused_and_leaves_nothing_in_flight(
    loop: LoopThread, pr: PullRequestRef
) -> None:
    client = FakeWorkflowClient()
    h = harness(loop, pr, client)
    first = h.submitter.submit(pr)
    taken = client.started[first]
    # a workflow with the next attempt's id already exists in Temporal
    next_id = run_id(pr, 2)
    client.started[next_id] = StartedWorkflow(
        dataclasses.replace(taken.review, run_id=next_id, attempt=2), "q", timedelta(0)
    )
    client.running.clear()
    with pytest.raises(DuplicateRun):
        h.submitter.submit(pr)
    assert h.state.in_flight(pr.repo, pr.pr_number) == ()
    assert (next_id, AttemptStatus.FAILED) in h.state.ended


def test_a_failed_start_ends_the_attempt_failed_and_raises(
    loop: LoopThread, pr: PullRequestRef
) -> None:
    client = FakeWorkflowClient(fail_start=True)
    h = harness(loop, pr, client)
    with pytest.raises(ConnectionError):
        h.submitter.submit(pr)
    assert h.state.in_flight(pr.repo, pr.pr_number) == ()
    assert h.state.ended == [(run_id(pr, 1), AttemptStatus.FAILED)]


def test_active_and_settle_orphans_follow_the_running_set(
    loop: LoopThread, pr: PullRequestRef
) -> None:
    h = harness(loop, pr)
    submitted = h.submitter.submit(pr)
    assert h.submitter.active(pr.repo, pr.pr_number) == (submitted,)
    assert h.submitter.settle_orphans(pr.repo, pr.pr_number) == 0
    h.client.running.clear()
    assert h.submitter.active(pr.repo, pr.pr_number) == ()
    assert h.submitter.settle_orphans(pr.repo, pr.pr_number) == 1
    assert h.submitter.settle_orphans(pr.repo, pr.pr_number) == 0
    assert h.state.ended == [(submitted, AttemptStatus.FAILED)]


def test_settle_orphans_does_not_end_an_attempt_that_submit_has_begun_but_not_started(
    loop: LoopThread, pr: PullRequestRef
) -> None:
    client = FakeWorkflowClient(block=threading.Event())
    h = harness(loop, pr, client)
    outcome: dict[str, object] = {}

    def submit() -> None:
        outcome["run_id"] = h.submitter.submit(pr)

    def settle() -> None:
        outcome["settled"] = h.submitter.settle_orphans(pr.repo, pr.pr_number)

    submitting = threading.Thread(target=submit)
    submitting.start()
    assert client.entered.wait(10)  # the attempt is begun; start_review is blocked
    settling = threading.Thread(target=settle)
    settling.start()
    settling.join(timeout=0.5)
    assert settling.is_alive(), "settle_orphans did not wait for submit"
    assert h.state.ended == []
    assert client.block is not None
    client.block.set()
    submitting.join(timeout=10)
    settling.join(timeout=10)
    assert outcome["settled"] == 0
    assert h.state.ended == []
    assert [row.run_id for row in h.state.in_flight(pr.repo, pr.pr_number)] == [outcome["run_id"]]


def test_active_waits_for_a_submit_in_progress(loop: LoopThread, pr: PullRequestRef) -> None:
    client = FakeWorkflowClient(block=threading.Event())
    h = harness(loop, pr, client)
    outcome: dict[str, object] = {}
    submitting = threading.Thread(target=lambda: outcome.update(run_id=h.submitter.submit(pr)))
    submitting.start()
    assert client.entered.wait(10)
    asking = threading.Thread(
        target=lambda: outcome.update(active=h.submitter.active(pr.repo, pr.pr_number))
    )
    asking.start()
    asking.join(timeout=0.5)
    assert asking.is_alive(), "active did not wait for submit"
    assert client.block is not None
    client.block.set()
    submitting.join(timeout=10)
    asking.join(timeout=10)
    assert outcome["active"] == (outcome["run_id"],)


def test_shutdown_stops_the_loop_and_cancels_nothing(loop: LoopThread, pr: PullRequestRef) -> None:
    h = harness(loop, pr)
    h.submitter.submit(pr)
    h.submitter.shutdown(supersede_running=True)
    assert not any(call.startswith("cancel:") for call in h.client.calls)


# ---------------------------------------------------------------- the SDK client adapter


class StubHandle:
    def __init__(self, owner: StubClient, workflow_id: str) -> None:
        self._owner = owner
        self._id = workflow_id

    async def cancel(self) -> None:
        self._owner.events.append(f"cancel:{self._id}")
        if self._owner.error is not None:
            raise self._owner.error

    async def describe(self) -> Any:
        self._owner.events.append(f"describe:{self._id}")
        if self._owner.error is not None:
            raise self._owner.error
        return self._owner.description


class StubClient:
    def __init__(self) -> None:
        self.events: list[str] = []
        self.started: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self.error: BaseException | None = None
        self.start_error: BaseException | None = None
        self.description: Any = None

    async def start_workflow(self, *args: Any, **kwargs: Any) -> None:
        self.started.append((args, kwargs))
        if self.start_error is not None:
            raise self.start_error

    def get_workflow_handle(self, workflow_id: str) -> StubHandle:
        return StubHandle(self, workflow_id)


def adapter(stub: StubClient) -> TemporalWorkflowClient:
    return TemporalWorkflowClient(cast("Client", stub))


def not_found() -> RPCError:
    return RPCError("gone", RPCStatusCode.NOT_FOUND, b"")


def test_the_sdk_adapter_rejects_duplicates_and_uses_the_run_id_as_the_workflow_id(
    loop: LoopThread, pr: PullRequestRef
) -> None:
    stub = StubClient()
    submitted_review = _review(pr)
    loop.call(
        adapter(stub).start_review(
            submitted_review,
            task_queue="crossguard-github",
            execution_timeout=timedelta(seconds=1020),
        )
    )
    ((args, kwargs),) = stub.started
    assert args == (WORKFLOW_NAME, submitted_review)
    assert kwargs["id"] == submitted_review.run_id
    assert kwargs["task_queue"] == "crossguard-github"
    assert kwargs["execution_timeout"] == timedelta(seconds=1020)
    assert kwargs["id_reuse_policy"] is WorkflowIDReusePolicy.REJECT_DUPLICATE
    assert kwargs["id_conflict_policy"] is WorkflowIDConflictPolicy.FAIL
    assert "memo" not in kwargs
    assert "search_attributes" not in kwargs


def test_the_sdk_adapter_maps_an_already_started_workflow_to_duplicate_run(
    loop: LoopThread, pr: PullRequestRef
) -> None:
    stub = StubClient()
    stub.start_error = WorkflowAlreadyStartedError("id", WORKFLOW_NAME)
    with pytest.raises(DuplicateRun) as caught:
        loop.call(
            adapter(stub).start_review(
                _review(pr), task_queue="q", execution_timeout=timedelta(seconds=1)
            )
        )
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__


def test_the_sdk_adapter_treats_a_missing_workflow_as_gone(
    loop: LoopThread, pr: PullRequestRef
) -> None:
    del pr
    stub = StubClient()
    stub.error = not_found()
    client = adapter(stub)
    loop.call(client.cancel("x"))
    assert loop.call(client.is_running("x")) is False


def test_the_sdk_adapter_does_not_hide_other_rpc_errors(loop: LoopThread) -> None:
    stub = StubClient()
    stub.error = RPCError("down", RPCStatusCode.UNAVAILABLE, b"")
    client = adapter(stub)
    with pytest.raises(RPCError):
        loop.call(client.cancel("x"))
    with pytest.raises(RPCError):
        loop.call(client.is_running("x"))


def test_the_sdk_adapter_reads_the_workflow_status(loop: LoopThread) -> None:
    stub = StubClient()
    client = adapter(stub)
    stub.description = dataclasses.make_dataclass("Described", ["status"])(
        WorkflowExecutionStatus.RUNNING
    )
    assert loop.call(client.is_running("x")) is True
    stub.description = dataclasses.make_dataclass("Described", ["status"])(
        WorkflowExecutionStatus.COMPLETED
    )
    assert loop.call(client.is_running("x")) is False


def _review(pr: PullRequestRef) -> ReviewWorkflowInput:
    return ReviewWorkflowInput(
        run_id=pr.run_id,
        repo=pr.repo,
        repo_id=pr.repo_id,
        pr_number=pr.pr_number,
        head_sha=pr.head_sha,
        attempt=pr.attempt,
        entry=str(pr.entry),
        trigger_ref="0" * 64,
    )


# ---------------------------------------------------------------- what cleanup left open


def test_a_check_run_whose_abort_failed_after_a_push_is_settled_by_the_reconciler(
    tmp_path: Path, loop: LoopThread
) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    client = FakeWorkflowClient()
    client.running.add(seeded.run_id)
    submitter = TemporalSubmitter(client, seeded.github, seeded.state, seeded.store, loop=loop)
    github_queue = seeded.activities["github"]
    prepared = github_queue.prepare(
        StageCall(seeded.run_id, "prepare", {"trigger": seeded.trigger_ref})
    )
    pushed = dataclasses.replace(seeded.pr, head_sha=OTHER_HEAD)
    seeded.github.add_pull_request(pushed)
    newer = submitter.submit(pushed)
    closing = StageResult(seeded.run_id, "scan", prepared.ref, "superseded")
    seeded.github.fail_on("abort_check_run")
    with pytest.raises(ApplicationError):
        github_queue.abort(closing)
    seeded.github.recover()
    github_queue.finish(closing)  # a failed abort does not stop finish
    (left_open,) = seeded.github.in_progress
    report = reconcile_once(
        seeded.config,
        seeded.github,
        seeded.state,
        submitter,
        now=lambda: datetime.now(UTC) + timedelta(hours=1),
    )
    assert report.aborted == (left_open.check_run_id,)
    assert report.started == ()
    assert seeded.github.get(left_open.check_run_id).conclusion == "cancelled"
    assert submitter.active(pushed.repo, pushed.pr_number) == (newer,)


# ---------------------------------------------------------------- a review that cannot start


PREPARE_TRIES = 3


def pass_and_run(seeded: SeededReview, client: FakeWorkflowClient, loop: LoopThread) -> int:
    """One reconcile pass, then the workflows it started as far as ``prepare``; their number."""
    submitter = TemporalSubmitter(client, seeded.github, seeded.state, seeded.store, loop=loop)
    report = reconcile_once(seeded.config, seeded.github, seeded.state, submitter)
    assert report.errors == ()
    queue = seeded.activities["github"]
    for started in report.started:
        review = client.started[started].review
        call = StageCall(started, "prepare", {"trigger": review.trigger_ref})
        answer = StageResult(started, "prepare", None, "failed")
        for _ in range(PREPARE_TRIES):
            try:
                answer = queue.prepare(call)
                break
            except ApplicationError as exc:
                if exc.non_retryable:
                    break
        if answer.status != "completed":
            queue.abort(answer)
            queue.finish(StageResult(started, "prepare", None, "failed"))
            client.running.discard(started)
    return len(report.started)


@pytest.fixture
def unreviewed(tmp_path: Path) -> SeededReview:
    seeded = seeded_review(tmp_path, marker=MARKER)
    seeded.state.end_attempt(seeded.run_id, AttemptStatus.FAILED)
    return seeded


def test_a_refused_pull_request_is_started_once_and_shows_why(
    unreviewed: SeededReview, loop: LoopThread
) -> None:
    def refuse(method: str) -> None:
        if method == "compare":
            raise ReviewRefusedError("too many files", Refusal.TOO_MANY_FILES)

    unreviewed.github.hook = refuse
    client = FakeWorkflowClient()
    assert [pass_and_run(unreviewed, client, loop) for _ in range(4)] == [1, 0, 0, 0]
    (run,) = unreviewed.github.check_run_list
    assert run.conclusion == "failure"
    assert run.summary is not None
    assert Refusal.TOO_MANY_FILES.value in run.summary


def test_a_failure_nobody_listed_ends_after_a_fixed_number_of_attempts(
    unreviewed: SeededReview, loop: LoopThread
) -> None:
    unreviewed.github.fail_on("issue_comments")
    client = FakeWorkflowClient()
    passes = [pass_and_run(unreviewed, client, loop) for _ in range(MAX_ATTEMPTS + 3)]
    # the seeded attempt was the first one of this head
    expected = MAX_ATTEMPTS - 1
    assert passes == [1] * expected + [0] * (len(passes) - expected)
    conclusions = [run.conclusion for run in unreviewed.github.check_run_list]
    assert conclusions == ["cancelled"] * (expected - 1) + ["failure"]


def test_a_fault_that_passes_in_time_ends_in_a_review(
    unreviewed: SeededReview, loop: LoopThread
) -> None:
    unreviewed.github.fail_on("compare")
    client = FakeWorkflowClient()
    assert pass_and_run(unreviewed, client, loop) == 1
    unreviewed.github.recover()
    assert pass_and_run(unreviewed, client, loop) == 1
    assert [run.conclusion for run in unreviewed.github.check_run_list] == ["cancelled", None]
    assert pass_and_run(unreviewed, client, loop) == 0
