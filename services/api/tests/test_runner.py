"""The attempt runner: numbering, superseding, deadlines and a Check Run never left in_progress.

Assertions are about properties (a Check Run was created and completed, the conclusion is a
valid ``Conclusion``, the chain verifies), never about what the stub stages output.
"""

from __future__ import annotations

import html
import json
import threading
from collections.abc import Callable
from dataclasses import replace

import pytest

from crossguard_api.config import ServiceConfig
from crossguard_api.context import attempt_dir
from crossguard_api.github_port import Refusal, ReviewRefusedError
from crossguard_api.ports import UnavailableLLM, UnavailableSandbox
from crossguard_api.runner import AttemptRunner
from crossguard_api.state import AttemptStatus, MemoryStateStore
from crossguard_api.testing import FakeClock, FakeServiceGitHub
from crossguard_audit import LedgerAuditSink
from crossguard_contracts import Conclusion, PatchProposal, RunRecord
from crossguard_pipeline import (
    EntryPoint,
    LLMError,
    LLMErrorKind,
    LLMRequest,
    PatchSandboxRequest,
    PullRequestLocator,
    PullRequestRef,
)

REPO = "example-org/acme-ledger"
HEAD = "a" * 40
WAIT = 10.0
RunnerFactory = Callable[..., AttemptRunner]
CONCLUSIONS = {conclusion.value for conclusion in Conclusion}


def _assert_chain_finished(sink: LedgerAuditSink, run_id: str) -> None:
    assert sink.chain_is_intact()
    assert sink.ledger_head() is not None
    last = json.loads(sink.stored(run_id)[-1])
    assert last["body"]["stage"] == "attempt"
    assert last["chain_id"] == run_id


def test_a_happy_run_completes_the_check_run_and_records_everything(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    sink: LedgerAuditSink,
    pr: PullRequestRef,
) -> None:
    runner = make_runner()
    run_id = runner.submit(pr)
    assert run_id == f"pr:{REPO}:12:{HEAD}:1"
    assert runner.wait(run_id, WAIT) is AttemptStatus.COMPLETED
    assert len(github.check_run_list) == 1
    check_run = github.check_run_list[0]
    assert check_run.status == "completed"
    assert check_run.conclusion in CONCLUSIONS
    assert github.in_progress == []
    _assert_chain_finished(sink, run_id)
    stored = state.run_record(run_id)
    assert stored is not None
    record = RunRecord.model_validate_json(stored)
    assert (record.run_id, record.ledger_head) == (run_id, None)  # the ledger was empty
    assert not attempt_dir(config.workdir, run_id).exists()
    assert state.in_flight(REPO, 12) == ()
    assert runner.active(REPO, 12) == ()


def test_a_record_names_the_ledger_head_from_before_its_run(
    make_runner: RunnerFactory, state: MemoryStateStore, sink: LedgerAuditSink, pr: PullRequestRef
) -> None:
    runner = make_runner()
    runner.wait(runner.submit(pr), WAIT)
    head = sink.ledger_head()
    assert head is not None
    second = runner.submit(pr)
    runner.wait(second, WAIT)
    stored = state.run_record(second)
    assert stored is not None
    assert RunRecord.model_validate_json(stored).ledger_head == head != sink.ledger_head()


def test_attempts_number_per_head_sha(
    make_runner: RunnerFactory, github: FakeServiceGitHub, pr: PullRequestRef
) -> None:
    runner = make_runner()
    other = replace(pr, head_sha="c" * 40)
    github.add_pull_request(other)
    first = runner.submit(pr)
    second = runner.submit(pr)
    third = runner.submit(other)
    assert [first, second, third] == [
        f"pr:{REPO}:12:{HEAD}:1",
        f"pr:{REPO}:12:{HEAD}:2",
        f"pr:{REPO}:12:{'c' * 40}:1",
    ]
    for run_id in (first, second, third):
        runner.wait(run_id, WAIT)
    assert github.in_progress == []


def test_a_locator_is_resolved_with_the_api_head(
    make_runner: RunnerFactory, github: FakeServiceGitHub, pr: PullRequestRef
) -> None:
    runner = make_runner()
    stale = PullRequestLocator.for_reconciler(
        repo=REPO, repo_id=5001, pr_number=12, installation_id=9001, head_sha="f" * 40
    )
    run_id = runner.submit(stale)
    assert run_id == f"pr:{REPO}:12:{pr.head_sha}:1"
    assert runner.wait(run_id, WAIT) is AttemptStatus.COMPLETED
    assert github.check_run_list[0].head_sha == pr.head_sha


def test_a_newer_attempt_supersedes_a_running_and_a_queued_one(
    make_runner: RunnerFactory,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    sink: LedgerAuditSink,
    pr: PullRequestRef,
) -> None:
    entered = threading.Event()
    release = threading.Event()
    blocked = [False]

    def hook(method: str) -> None:
        if method == "default_branch" and not blocked[0]:
            blocked[0] = True
            entered.set()
            assert release.wait(WAIT)

    github.hook = hook
    runner = make_runner()
    run_a = runner.submit(pr)
    assert entered.wait(WAIT)
    run_b = runner.submit(pr)
    run_c = runner.submit(pr)
    release.set()
    assert runner.wait(run_a, WAIT) is AttemptStatus.SUPERSEDED
    assert runner.wait(run_b, WAIT) is AttemptStatus.SUPERSEDED
    assert runner.wait(run_c, WAIT) is AttemptStatus.COMPLETED
    # A created one and it was cancelled; B never started so it created none; C completed.
    assert github.check_run_list[0].conclusion == "cancelled"
    assert len(github.check_run_list) == 2
    assert github.check_run_list[1].conclusion in CONCLUSIONS
    assert github.in_progress == []
    assert state.in_flight(REPO, 12) == ()
    for run_id in (run_a, run_b, run_c):
        _assert_chain_finished(sink, run_id)


def test_a_stored_attempt_the_runner_does_not_hold_is_superseded_and_settled(
    make_runner: RunnerFactory, state: MemoryStateStore, pr: PullRequestRef
) -> None:
    runner = make_runner()
    state.begin_attempt("dead-1", REPO, 12, "d" * 40, 1, EntryPoint.PULL_REQUEST_EVENT)
    state.begin_attempt("dead-2", REPO, 12, "d" * 40, 2, EntryPoint.PULL_REQUEST_EVENT)
    assert runner.settle_orphans(REPO, 12) == 2
    assert runner.settle_orphans(REPO, 12) == 0
    state.begin_attempt("dead-3", REPO, 12, "d" * 40, 3, EntryPoint.PULL_REQUEST_EVENT)
    runner.wait(runner.submit(pr), WAIT)
    assert state.in_flight(REPO, 12) == ()
    assert state.end_attempt("dead-3", AttemptStatus.FAILED) is False


@pytest.mark.parametrize("failing", ["compare", "eligibility_facts"])
def test_a_crash_concludes_failure_naming_only_the_exception_type(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    github: FakeServiceGitHub,
    sink: LedgerAuditSink,
    pr: PullRequestRef,
    failing: str,
) -> None:
    github.fail_on(failing)
    runner = make_runner()
    run_id = runner.submit(pr)
    assert runner.wait(run_id, WAIT) is AttemptStatus.FAILED
    assert len(github.check_run_list) == 1
    check_run = github.check_run_list[0]
    assert check_run.status == "completed"
    assert check_run.conclusion == Conclusion.FAILURE.value
    assert check_run.summary is not None
    assert "GitHubError" in check_run.summary
    assert "injected" not in check_run.summary
    assert github.in_progress == []
    assert not attempt_dir(config.workdir, run_id).exists()
    _assert_chain_finished(sink, run_id)


@pytest.mark.parametrize("reason", list(Refusal))
def test_a_permanent_refusal_concludes_failure_with_its_reason(
    make_runner: RunnerFactory, github: FakeServiceGitHub, pr: PullRequestRef, reason: Refusal
) -> None:
    def refuse(method: str) -> None:
        if method == "compare":
            raise ReviewRefusedError("text from elsewhere", reason)

    github.hook = refuse
    runner = make_runner()
    assert runner.wait(runner.submit(pr), WAIT) is AttemptStatus.FAILED
    (check_run,) = github.check_run_list
    assert check_run.conclusion == Conclusion.FAILURE.value
    assert check_run.summary is not None
    assert html.escape(reason.value) in check_run.summary
    assert "text from elsewhere" not in check_run.summary


def test_a_run_past_its_deadline_is_aborted_timed_out(
    make_runner: RunnerFactory,
    github: FakeServiceGitHub,
    config: ServiceConfig,
    clock: FakeClock,
    state: MemoryStateStore,
    sink: LedgerAuditSink,
    pr: PullRequestRef,
) -> None:
    def hook(method: str) -> None:
        if method == "compare":
            clock.advance(config.run_timeout_seconds + 1)

    github.hook = hook
    runner = make_runner()
    run_id = runner.submit(pr)
    assert runner.wait(run_id, WAIT) is AttemptStatus.TIMED_OUT
    assert [run.conclusion for run in github.check_run_list] == ["timed_out"]
    assert github.in_progress == []
    assert state.in_flight(REPO, 12) == ()
    _assert_chain_finished(sink, run_id)


@pytest.mark.parametrize(
    ("setup", "expected"),
    [
        (("compare", "conclude_check_run"), AttemptStatus.FAILED),
        (("create_check_run",), AttemptStatus.FAILED),
    ],
)
def test_a_failed_publication_still_ends_the_attempt_and_finishes_the_chain(
    make_runner: RunnerFactory,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    sink: LedgerAuditSink,
    pr: PullRequestRef,
    setup: tuple[str, ...],
    expected: AttemptStatus,
) -> None:
    for method in setup:
        github.fail_on(method)
    runner = make_runner()
    run_id = runner.submit(pr)
    # wait() re-raises anything the worker raised, so a clean return is the assertion
    assert runner.wait(run_id, WAIT) is expected
    assert state.in_flight(REPO, 12) == ()
    _assert_chain_finished(sink, run_id)
    if "create_check_run" not in setup:
        # the conclusion could not be published: the reconciler finds it later
        assert len(github.in_progress) == 1


def test_a_failed_abort_is_logged_and_does_not_raise(
    make_runner: RunnerFactory,
    github: FakeServiceGitHub,
    config: ServiceConfig,
    clock: FakeClock,
    state: MemoryStateStore,
    sink: LedgerAuditSink,
    pr: PullRequestRef,
) -> None:
    def hook(method: str) -> None:
        if method == "compare":
            clock.advance(config.run_timeout_seconds + 1)

    github.hook = hook
    github.fail_on("abort_check_run")
    runner = make_runner()
    run_id = runner.submit(pr)
    assert runner.wait(run_id, WAIT) is AttemptStatus.TIMED_OUT
    assert state.in_flight(REPO, 12) == ()
    _assert_chain_finished(sink, run_id)


def test_shutdown_leaves_nothing_in_progress(
    make_runner: RunnerFactory, github: FakeServiceGitHub, pr: PullRequestRef
) -> None:
    runner = make_runner()
    run_id = runner.submit(pr)
    runner.shutdown(supersede_running=True)
    assert runner.wait(run_id, WAIT) in {AttemptStatus.COMPLETED, AttemptStatus.SUPERSEDED}
    assert github.in_progress == []


def test_the_default_ports_fail_closed() -> None:
    request = LLMRequest(
        purpose="verdict", system_prompt="s", input_text="i", json_schema={}, model_id="m"
    )
    with pytest.raises(LLMError) as raised:
        UnavailableLLM().complete(request)
    assert raised.value.kind is LLMErrorKind.UNAVAILABLE
    result = UnavailableSandbox().run(
        PatchSandboxRequest(
            head_dir=None,
            default_branch_dir=None,
            proposal=PatchProposal(target_finding_ids=["F-000000000000"], unified_diff="x"),
            targets=(),
        )
    )
    assert result.patch_applied is False
    assert result.default_branch_tests_passed is False


def test_an_unknown_run_id_is_refused_by_wait(make_runner: RunnerFactory) -> None:
    with pytest.raises(KeyError):
        make_runner().wait("no-such-run", 0.1)


def test_a_pipeline_that_publishes_no_conclusion_is_concluded_failure(
    monkeypatch: pytest.MonkeyPatch,
    make_runner: RunnerFactory,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    sink: LedgerAuditSink,
    pr: PullRequestRef,
) -> None:
    def returns_without_concluding(ctx: object, ports: object) -> object:
        return object()

    monkeypatch.setattr("crossguard_api.runner.run_review", returns_without_concluding)
    runner = make_runner()
    run_id = runner.submit(pr)
    assert runner.wait(run_id, WAIT) is AttemptStatus.FAILED
    assert len(github.check_run_list) == 1
    check_run = github.check_run_list[0]
    assert check_run.status == "completed"
    assert check_run.conclusion == Conclusion.FAILURE.value
    assert github.in_progress == []
    assert state.run_record(run_id) is None
    assert state.in_flight(REPO, 12) == ()
    _assert_chain_finished(sink, run_id)
