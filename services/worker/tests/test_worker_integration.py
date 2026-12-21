"""Workflow tests against a local Temporal dev server. WRITTEN AND NEVER EXECUTED.

No Temporal server binary was available when these were written, none may be downloaded, and
these tests have not been run: they may fail on first use. They are skipped unless the
environment variable ``CROSSGUARD_TEST_TEMPORAL_CLI`` names an existing Temporal CLI binary,
which is passed to the SDK as ``dev_server_existing_path`` so that nothing is fetched. Nothing
else in the repository starts a server.

The arrangement is the production one: one event loop on a ``LoopThread`` holds the dev
server's client and the workers, and the (synchronous) submitter drives it from the test thread.
All four queues run in this process on the seeded fakes (fake GitHub, memory stores). Every test
asserts that no Check Run is left ``in_progress`` and that the attempt ended; none asserts what
the stub pipeline produces.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Iterator
from concurrent.futures import Future
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any, cast

import pytest
from temporalio import activity
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import UnsandboxedWorkflowRunner, Worker

import crossguard_worker.workflow as workflow_module
from crossguard_api.github_port import Comparison
from crossguard_api.state import AttemptStatus
from crossguard_pipeline import PullRequestRef
from crossguard_worker.activities import ReviewActivities
from crossguard_worker.messages import QUEUE_NAMES, StageCall, StageResult
from crossguard_worker.serving import worker_options
from crossguard_worker.submitter import LoopThread, TemporalSubmitter, TemporalWorkflowClient
from crossguard_worker.testing import BASE, REPO, SeededReview, seeded_review
from crossguard_worker.workflow import PRReviewWorkflow

CLI = os.environ.get("CROSSGUARD_TEST_TEMPORAL_CLI", "")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (CLI and Path(CLI).is_file()),
        reason="CROSSGUARD_TEST_TEMPORAL_CLI does not name an existing Temporal CLI binary",
    ),
]

WAIT = 120.0
OTHER_HEAD = "d" * 40


def start_server() -> Any:
    """The local dev server from the binary the environment names; the SDK downloads nothing."""
    return cast("Any", WorkflowEnvironment).start_local(dev_server_existing_path=CLI)


class Gates:
    """Cross-thread signals shared with the activity subclasses below."""

    entered = threading.Event()
    release = threading.Event()
    sleep_seconds = 0.0


class BlockedScan(ReviewActivities):
    @activity.defn(name="scan")
    def scan(self, call: StageCall) -> StageResult:
        Gates.entered.set()
        Gates.release.wait(WAIT)
        return super().scan(call)


class SleepingScan(ReviewActivities):
    @activity.defn(name="scan")
    def scan(self, call: StageCall) -> StageResult:
        time.sleep(Gates.sleep_seconds)
        return super().scan(call)


class BlockedPrepare(ReviewActivities):
    """Creates the Check Run, then waits: a cancellation lands while ``prepare`` is running."""

    @activity.defn(name="prepare")
    def prepare(self, call: StageCall) -> StageResult:
        result = super().prepare(call)
        Gates.entered.set()
        Gates.release.wait(WAIT)
        return result


class Rig:
    def __init__(
        self,
        seeded: SeededReview,
        loop: LoopThread,
        env: WorkflowEnvironment,
        submitter: TemporalSubmitter,
    ) -> None:
        self.seeded = seeded
        self.loop = loop
        self.env = env
        self.submitter = submitter

    def result(self, run_id: str) -> StageResult:
        handle = self.env.client.get_workflow_handle(run_id, result_type=StageResult)
        return self.loop.call(handle.result(), timeout=WAIT)

    def assert_closed(self) -> None:
        assert self.seeded.github.in_progress == []
        assert self.seeded.state.in_flight(self.seeded.pr.repo, self.seeded.pr.pr_number) == ()
        assert self.seeded.sink.chain_is_intact()


def make_rig(
    tmp_path: Path,
    stack: list[Any],
    *,
    override: dict[str, type[ReviewActivities]] | None = None,
    unsandboxed: bool = False,
) -> Rig:
    Gates.entered.clear()
    Gates.release.clear()
    seeded = seeded_review(tmp_path, marker="marker-integration")
    seeded.state.end_attempt(seeded.run_id, AttemptStatus.COMPLETED)
    loop = LoopThread()
    stack.append(loop)
    env = loop.call(start_server(), timeout=WAIT)
    stack.append(env)
    runner: dict[str, Any] = {"workflow_runner": UnsandboxedWorkflowRunner()} if unsandboxed else {}
    for key, instance in seeded.activities.items():
        kind = (override or {}).get(key, ReviewActivities)
        activities = kind(instance.deps)
        extra: dict[str, Any] = (
            {"workflows": [PRReviewWorkflow], **runner} if key == "github" else {}
        )
        worker = Worker(
            env.client,
            task_queue=QUEUE_NAMES[key],
            **worker_options(activities.for_queue(key), 4),
            **extra,
        )
        stack.append(loop.start(worker.run()))
    submitter = TemporalSubmitter(
        TemporalWorkflowClient(env.client),
        seeded.github,
        seeded.state,
        seeded.store,
        loop=loop,
    )
    return Rig(seeded, loop, env, submitter)


@pytest.fixture
def stack() -> Iterator[list[Any]]:
    held: list[Any] = []
    yield held
    Gates.release.set()
    for item in reversed(held):
        if isinstance(item, Future):
            item.cancel()
        elif isinstance(item, WorkflowEnvironment):
            loop = next(i for i in held if isinstance(i, LoopThread))
            loop.call(item.shutdown(), timeout=WAIT)
        elif isinstance(item, LoopThread):
            item.stop()


def test_a_happy_run_concludes_its_check_run_and_ends_the_attempt(
    tmp_path: Path, stack: list[Any]
) -> None:
    rig = make_rig(tmp_path, stack)
    run_id = rig.submitter.submit(rig.seeded.pr)
    assert rig.result(run_id).status == "completed"
    rig.assert_closed()
    assert [run.status for run in rig.seeded.github.check_run_list] == ["completed"]


def test_a_new_trigger_supersedes_the_attempt_in_flight(tmp_path: Path, stack: list[Any]) -> None:
    rig = make_rig(tmp_path, stack, override={"scan": BlockedScan})
    first = rig.submitter.submit(rig.seeded.pr)
    assert Gates.entered.wait(WAIT)
    second = rig.submitter.submit(rig.seeded.pr)
    Gates.release.set()
    assert rig.result(first).status == "superseded"
    assert rig.result(second).status == "completed"
    rig.assert_closed()
    conclusions = sorted(run.conclusion or "" for run in rig.seeded.github.check_run_list)
    assert "cancelled" in conclusions


def test_a_new_push_during_prepare_leaves_no_check_run_in_progress(
    tmp_path: Path, stack: list[Any]
) -> None:
    # amendment 1: the cancellation lands while prepare runs; cleanup waits for prepare to end
    rig = make_rig(tmp_path, stack, override={"github": BlockedPrepare})
    seeded = rig.seeded
    seeded.github.set_tree(REPO, OTHER_HEAD, {"app/main.py": "# new push\n"})
    seeded.github.set_comparison(REPO, BASE, OTHER_HEAD, Comparison("c" * 40, (), ()))
    pushed: PullRequestRef = replace(seeded.pr, head_sha=OTHER_HEAD)
    first = rig.submitter.submit(seeded.pr)
    assert Gates.entered.wait(WAIT)
    second = rig.submitter.submit(pushed)  # asks the first workflow to cancel while it prepares
    Gates.release.set()
    assert rig.result(first).status == "superseded"
    assert rig.result(second).status == "completed"
    rig.assert_closed()


def test_an_activity_failure_concludes_the_check_run_as_a_failure(
    tmp_path: Path, stack: list[Any]
) -> None:
    rig = make_rig(tmp_path, stack)
    rig.seeded.github.fail_on("eligibility_facts")
    run_id = rig.submitter.submit(rig.seeded.pr)
    assert rig.result(run_id).status == "failed"
    rig.assert_closed()
    assert [run.conclusion for run in rig.seeded.github.check_run_list] == ["failure"]


def test_the_body_timer_aborts_the_check_run_timed_out(
    tmp_path: Path, stack: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(workflow_module, "BODY_TIMEOUT", timedelta(seconds=2))
    Gates.sleep_seconds = 5.0
    rig = make_rig(tmp_path, stack, override={"scan": SleepingScan}, unsandboxed=True)
    run_id = rig.submitter.submit(rig.seeded.pr)
    assert rig.result(run_id).status == "timed_out"
    rig.assert_closed()
    assert [run.conclusion for run in rig.seeded.github.check_run_list] == ["timed_out"]
