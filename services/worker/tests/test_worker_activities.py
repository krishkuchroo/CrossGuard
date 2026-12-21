"""The activities by hand: retries, the error boundary, descriptor paths and port isolation."""

from __future__ import annotations

import asyncio
import dataclasses
from pathlib import Path

import pytest
from temporalio import exceptions as temporal_exceptions
from temporalio.api.failure.v1 import Failure
from temporalio.converter import DataConverter
from temporalio.exceptions import ApplicationError

from crossguard_api.context import attempt_dir
from crossguard_api.github_port import TreeRefusedError
from crossguard_api.state import AttemptStatus
from crossguard_audit import LedgerAuditSink
from crossguard_contracts import AuditEvent, AuditEventDraft, Conclusion
from crossguard_pipeline import CHECK_RUN_NAME, PullRequestRef, stages
from crossguard_worker import codec
from crossguard_worker.activities import ReviewActivities, deps_for_queue
from crossguard_worker.context import (
    ContextDescriptor,
    DescriptorError,
    rebuild,
)
from crossguard_worker.messages import (
    ACTIVITY_QUEUES,
    REVIEW_ORDER,
    STAGE_OUTPUT,
    STAGE_REFS,
    StageCall,
    StageResult,
)
from crossguard_worker.refs import ContentStore
from crossguard_worker.testing import (
    HEAD,
    REPO,
    SeededReview,
    call_stage,
    run_by_hand,
    seeded_review,
)

MARKER = "marker-b2e871"


def stage_events(sink: LedgerAuditSink, run_id: str, stage: str) -> int:
    return sum(
        1
        for text in sink.stored(run_id)
        if AuditEvent.model_validate_json(text).body.get("stage") == stage
    )


def advance(seeded: SeededReview, upto: str) -> dict[str, str]:
    """Run the stages up to and including ``upto``; the attempt stays in flight."""
    refs = {"trigger": seeded.trigger_ref}
    for stage in REVIEW_ORDER:
        _, result = call_stage(seeded, stage, refs)
        assert result.status == "completed"
        assert result.ref is not None
        refs[STAGE_OUTPUT[stage]] = result.ref
        if stage == upto:
            break
    return refs


def failure_text(error: BaseException) -> str:
    failure = Failure()
    DataConverter.default.failure_converter.to_failure(
        error, DataConverter.default.payload_converter, failure
    )
    return failure.SerializeToString().decode("latin-1")


def application_error(call: object, *args: object) -> ApplicationError:
    assert callable(call)
    with pytest.raises(ApplicationError) as caught:
        call(*args)
    return caught.value


# ---------------------------------------------------------------- retries are idempotent


@pytest.mark.parametrize("stage", ["scan", "gate", "conclude"])
def test_a_stage_called_twice_stores_one_digest_and_emits_one_event(
    tmp_path: Path, stage: str
) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    refs = advance(seeded, REVIEW_ORDER[REVIEW_ORDER.index(stage) - 1])
    _, first = call_stage(seeded, stage, refs)
    _, second = call_stage(seeded, stage, refs)
    assert first.ref is not None
    assert first.ref == second.ref
    emitted = "conclude_check_run" if stage == "conclude" else stage
    assert stage_events(seeded.sink, seeded.run_id, emitted) == 1
    assert seeded.sink.chain_is_intact()
    if stage == "conclude":
        assert seeded.github.calls.count("conclude_check_run") == 1
        assert seeded.github.in_progress == []


def test_abort_twice_aborts_once_with_the_matching_conclusion(tmp_path: Path) -> None:
    for status, expected in (("superseded", "cancelled"), ("timed_out", "timed_out")):
        seeded = seeded_review(tmp_path / status, marker=MARKER)
        refs = advance(seeded, "prepare")
        closing = StageResult(seeded.run_id, "scan", refs["context"], status)
        github = seeded.activities["github"]
        assert github.abort(closing).status == status
        assert github.abort(closing).status == status
        assert seeded.github.calls.count("abort_check_run") == 1
        assert [run.conclusion for run in seeded.github.check_run_list] == [expected]


def test_a_failed_abort_concludes_failure_naming_the_stage(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    refs = advance(seeded, "prepare")
    closing = StageResult(seeded.run_id, "verify", refs["context"], "failed")
    seeded.activities["github"].abort(closing)
    seeded.activities["github"].abort(closing)
    assert seeded.github.calls.count("conclude_check_run") == 1
    (run,) = seeded.github.check_run_list
    assert run.conclusion == "failure"
    assert run.summary is not None
    assert "verify" in run.summary


def test_abort_without_a_ref_leaves_no_check_run_in_progress(tmp_path: Path) -> None:
    # prepare finished but the workflow never saw its result: the descriptor is unknown
    seeded = seeded_review(tmp_path, marker=MARKER)
    advance(seeded, "prepare")
    assert len(seeded.github.in_progress) == 1
    closing = StageResult(seeded.run_id, "prepare", None, "superseded")
    seeded.activities["github"].abort(closing)
    seeded.activities["github"].abort(closing)
    assert seeded.github.in_progress == []
    assert [run.conclusion for run in seeded.github.check_run_list] == ["cancelled"]
    assert seeded.github.calls.count("abort_check_run") == 1


def test_abort_without_a_ref_and_without_a_check_run_does_nothing(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    closing = StageResult(seeded.run_id, "prepare", None, "timed_out")
    result = seeded.activities["github"].abort(closing)
    assert result.status == "timed_out"
    assert "abort_check_run" not in seeded.github.calls
    assert "conclude_check_run" not in seeded.github.calls
    assert seeded.github.check_run_list == []


def begin_second_attempt(seeded: SeededReview) -> PullRequestRef:
    newer = dataclasses.replace(seeded.pr, attempt=2)
    seeded.state.begin_attempt(
        newer.run_id, newer.repo, newer.pr_number, newer.head_sha, newer.attempt, newer.entry
    )
    return newer


def test_the_abort_sweep_aborts_only_the_check_run_of_its_own_attempt(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    older_check_run = seeded.github.create_check_run(seeded.pr, CHECK_RUN_NAME)
    newer = begin_second_attempt(seeded)
    newer_check_run = seeded.github.create_check_run(newer, CHECK_RUN_NAME)
    closing = StageResult(seeded.run_id, "prepare", None, "superseded")
    seeded.activities["github"].abort(closing)
    assert seeded.github.get(older_check_run).conclusion == "cancelled"
    assert seeded.github.get(newer_check_run).status == "in_progress"
    assert seeded.github.calls.count("abort_check_run") == 1


def test_a_check_run_without_an_external_id_is_neither_swept_nor_adopted(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    foreign = seeded.github.seed_check_run(REPO, HEAD, CHECK_RUN_NAME, "in_progress")
    other = seeded.github.seed_check_run(
        REPO,
        HEAD,
        CHECK_RUN_NAME,
        "in_progress",
        external_id="pr:example-org/other:1:" + "a" * 40 + ":1",
    )
    seeded.activities["github"].abort(StageResult(seeded.run_id, "prepare", None, "superseded"))
    assert seeded.github.get(foreign).status == "in_progress"
    assert seeded.github.get(other).status == "in_progress"
    result = seeded.activities["github"].prepare(
        StageCall(seeded.run_id, "prepare", {"trigger": seeded.trigger_ref})
    )
    assert result.status == "completed"
    assert len(seeded.github.check_run_list) == 3  # a new one: neither was adopted
    assert seeded.github.get(foreign).status == "in_progress"
    assert seeded.github.get(other).status == "in_progress"


def test_a_superseded_attempts_abort_cannot_cancel_the_check_run_of_the_new_attempt(
    tmp_path: Path,
) -> None:
    # the sequence that lost a conclusion: A prepared, B submitted on the same head, B prepare,
    # A abort, B conclude
    seeded = seeded_review(tmp_path, marker=MARKER)
    github = seeded.activities["github"]
    refs_a = advance(seeded, "prepare")
    seeded.state.end_attempt(seeded.run_id, AttemptStatus.SUPERSEDED)  # what submit does to A
    newer = begin_second_attempt(seeded)
    trigger_b = seeded.store.put("pr", codec.dump("pr", newer))
    prepared_b = github.prepare(StageCall(newer.run_id, "prepare", {"trigger": trigger_b}))
    assert prepared_b.status == "completed" and prepared_b.ref is not None
    assert len(seeded.github.check_run_list) == 2  # B did not adopt A's
    github.abort(StageResult(seeded.run_id, "scan", refs_a["context"], "superseded"))
    github.abort(StageResult(seeded.run_id, "prepare", None, "superseded"))  # also without a ref
    run_a, run_b = seeded.github.check_run_list
    assert (run_a.status, run_a.conclusion) == ("completed", "cancelled")
    assert run_b.status == "in_progress"
    refs_b = {"trigger": trigger_b, "context": prepared_b.ref}
    for stage in REVIEW_ORDER[1:]:
        _, result = call_stage_for(seeded, newer, stage, refs_b)
        assert result.status == "completed"
        assert result.ref is not None
        refs_b[STAGE_OUTPUT[stage]] = result.ref
    run_a, run_b = seeded.github.check_run_list
    assert run_a.conclusion == "cancelled"
    assert run_b.status == "completed"
    assert run_b.conclusion in {c.value for c in Conclusion}
    assert run_b.conclusion != "cancelled"
    assert seeded.github.in_progress == []


def call_stage_for(
    seeded: SeededReview, pr: PullRequestRef, stage: str, refs: dict[str, str]
) -> tuple[StageCall, StageResult]:
    call = StageCall(pr.run_id, stage, {key: refs[key] for key in STAGE_REFS[stage]})
    return call, seeded.activities[ACTIVITY_QUEUES[stage]].methods()[stage](call)


def test_abort_refuses_a_status_it_does_not_handle(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    error = application_error(
        seeded.activities["github"].abort, StageResult(seeded.run_id, "scan", None, "completed")
    )
    assert error.type == "StageInputError"
    assert error.non_retryable


def test_finish_twice_ends_the_attempt_once(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    refs = advance(seeded, "scan")
    assert refs
    root = attempt_dir(seeded.checkouts_root, seeded.run_id)
    assert root.exists()
    closing = StageResult(seeded.run_id, "scan", None, "failed")
    github = seeded.activities["github"]
    assert github.finish(closing).status == "failed"
    ledger = seeded.sink.ledger_stored()
    assert len(ledger) == 1
    assert github.finish(closing).status == "failed"
    assert stage_events(seeded.sink, seeded.run_id, "attempt") == 1
    assert seeded.sink.ledger_stored() == ledger
    assert seeded.sink.chain_is_intact()
    assert seeded.state.in_flight(seeded.pr.repo, seeded.pr.pr_number) == ()
    assert not root.exists()
    assert seeded.state.end_attempt(seeded.run_id, AttemptStatus.COMPLETED) is False


def test_finish_refuses_a_status_that_is_not_an_attempt_status(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    error = application_error(
        seeded.activities["github"].finish, StageResult(seeded.run_id, "scan", None, "bogus")
    )
    assert error.type == "StageInputError"


# ---------------------------------------------------------------- amendment: superseded


def files_under(root: Path) -> set[Path]:
    return set(root.rglob("*")) if root.exists() else set()


def test_a_stage_after_the_attempt_ended_touches_nothing(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    messages = run_by_hand(seeded)
    calls = [m for m in messages if isinstance(m, StageCall)]
    assert [c.stage for c in calls] == list(REVIEW_ORDER)
    files = files_under(seeded.checkouts_root)
    events = len(seeded.sink.stored(seeded.run_id))
    for call in calls:
        activities = seeded.activities[ACTIVITY_QUEUES[call.stage]]
        result = activities.methods()[call.stage](call)
        assert result == StageResult(seeded.run_id, call.stage, None, "superseded")
    assert files_under(seeded.checkouts_root) == files
    assert len(seeded.sink.stored(seeded.run_id)) == events
    assert not attempt_dir(seeded.checkouts_root, seeded.run_id).exists()


def test_the_same_stage_while_in_flight_does_write_files(tmp_path: Path) -> None:
    # positive control for the test above: the check is what stops the writes
    seeded = seeded_review(tmp_path, marker=MARKER)
    refs = advance(seeded, "manifest_checks")
    root = attempt_dir(seeded.checkouts_root, seeded.run_id)
    assert (root / "artifacts").is_dir()
    assert refs


# ---------------------------------------------------------------- the error boundary


def test_a_pipeline_exception_reaches_the_caller_as_its_class_name_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    refs = advance(seeded, "prepare")

    original = RuntimeError(f"scanner output {MARKER}")
    original.__cause__ = ValueError(f"inner {MARKER}")

    def explode(*args: object, **kwargs: object) -> object:
        raise original

    monkeypatch.setattr(stages, "scan", explode)
    with pytest.raises(ApplicationError) as caught:
        call_stage(seeded, "scan", refs)
    error = caught.value
    assert error.type == "RuntimeError"
    assert not error.non_retryable
    assert error.__cause__ is None
    assert error.__suppress_context__
    assert MARKER not in failure_text(error)
    # positive control: the exception it replaced would have carried the marker
    assert MARKER in failure_text(original)


def test_the_failure_history_carries_the_type_and_a_code_written_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    refs = advance(seeded, "prepare")

    def explode(*args: object, **kwargs: object) -> object:
        raise KeyError(MARKER)

    monkeypatch.setattr(stages, "manifest_checks", explode)
    error = application_error(
        seeded.activities["scan"].manifest_checks,
        StageCall(seeded.run_id, "manifest_checks", {"context": refs["context"]}),
    )
    failure = Failure()
    DataConverter.default.failure_converter.to_failure(
        error, DataConverter.default.payload_converter, failure
    )
    assert failure.application_failure_info.type == "KeyError"
    assert failure.message == "manifest_checks failed"
    assert not failure.HasField("cause")


def test_a_content_mismatch_is_not_retryable(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    refs = advance(seeded, "prepare")
    digest = refs["context"]
    kind, body = seeded.blobs[digest]
    seeded.blobs[digest] = (kind, body + " ")
    error = application_error(
        seeded.activities["github"].check_eligibility, *[call_for(seeded, refs)]
    )
    assert error.type == "ContentMismatch"
    assert error.non_retryable
    assert MARKER not in failure_text(error)


def call_for(seeded: SeededReview, refs: dict[str, str]) -> StageCall:
    return StageCall(seeded.run_id, "check_eligibility", {"context": refs["context"]})


def test_a_github_failure_stays_retryable_and_leaks_nothing(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    refs = advance(seeded, "prepare")
    seeded.github.fail_on("eligibility_facts")
    error = application_error(seeded.activities["github"].check_eligibility, call_for(seeded, refs))
    assert error.type == "GitHubError"
    assert not error.non_retryable
    assert "injected failure" not in failure_text(error)


def test_a_refused_tree_leaves_one_failed_check_run_and_is_not_retried(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)

    def refuse(method: str) -> None:
        if method == "download_tree":
            raise TreeRefusedError(MARKER)

    seeded.github.hook = refuse
    call = StageCall(seeded.run_id, "prepare", {"trigger": seeded.trigger_ref})
    error = application_error(seeded.activities["github"].prepare, call)
    assert error.type == "TreeRefusedError"
    assert error.non_retryable
    assert MARKER not in failure_text(error)
    # what the workflow does next must not add a second result
    seeded.activities["github"].abort(StageResult(seeded.run_id, "prepare", None, "failed"))
    (run,) = seeded.github.check_run_list
    assert (run.status, run.conclusion) == ("completed", "failure")
    assert run.external_id == seeded.run_id
    assert not attempt_dir(seeded.checkouts_root, seeded.run_id).exists()


def test_a_try_that_runs_past_its_time_limit_does_not_spoil_the_next(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    github = seeded.activities["github"]
    call = StageCall(seeded.run_id, "prepare", {"trigger": seeded.trigger_ref})
    second: list[StageResult] = []

    def start_the_second(method: str) -> None:
        if method == "download_tree":
            seeded.github.hook = None
            second.append(github.prepare(call))

    seeded.github.hook = start_the_second
    late = application_error(github.prepare, call)
    assert (late.type, late.non_retryable) == ("GitHubError", False)
    assert [result.status for result in second] == ["completed"]
    (run,) = seeded.github.check_run_list
    assert run.status == "in_progress"
    root = attempt_dir(seeded.checkouts_root, seeded.run_id)
    assert (root / "head" / "app" / "main.py").read_text() == f"# {MARKER}\n"
    assert sorted(path.name for path in root.iterdir()) == ["default", "head", "merge_base"]


@pytest.mark.parametrize("refused", [True, False])
def test_a_try_that_outlives_its_attempt_changes_nothing(tmp_path: Path, refused: bool) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)

    def end_the_attempt(method: str) -> None:
        if method == "download_tree":
            seeded.github.hook = None
            seeded.state.end_attempt(seeded.run_id, AttemptStatus.COMPLETED)
            if refused:
                raise TreeRefusedError(MARKER)

    seeded.github.hook = end_the_attempt
    prepare = seeded.activities["github"].prepare
    call = StageCall(seeded.run_id, "prepare", {"trigger": seeded.trigger_ref})
    if refused:
        assert application_error(prepare, call).type == "TreeRefusedError"
    else:
        assert prepare(call) == StageResult(seeded.run_id, "prepare", None, "superseded")
    assert seeded.github.check_run_list == []
    assert not attempt_dir(seeded.checkouts_root, seeded.run_id).exists()


def test_a_download_that_fails_on_the_way_is_retried_without_a_check_run(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    seeded.github.fail_on("download_tree")
    call = StageCall(seeded.run_id, "prepare", {"trigger": seeded.trigger_ref})
    error = application_error(seeded.activities["github"].prepare, call)
    assert error.type == "GitHubError"
    assert not error.non_retryable
    assert seeded.github.check_run_list == []


def test_a_call_for_another_stage_or_without_its_refs_is_refused(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    github = seeded.activities["github"]
    wrong_stage = StageCall(seeded.run_id, "scan", {"context": "0" * 64})
    assert application_error(github.check_eligibility, wrong_stage).type == "StageInputError"
    no_refs = StageCall(seeded.run_id, "check_eligibility", {})
    assert application_error(github.check_eligibility, no_refs).type == "StageInputError"
    bad_run = StageCall("not-a-run-id", "check_eligibility", {"context": "0" * 64})
    assert application_error(github.check_eligibility, bad_run).type == "StageInputError"


class FailingStore:
    """A store that cannot keep one kind, to fail ``prepare`` after the Check Run exists."""

    def __init__(self, inner: ContentStore, kind: str) -> None:
        self._inner = inner
        self._kind = kind

    def put(self, kind: str, body: str) -> str:
        if kind == self._kind:
            raise OSError(f"disk {MARKER}")
        return self._inner.put(kind, body)

    def get(self, digest: str) -> str:
        return self._inner.get(digest)


def test_prepare_concludes_the_check_run_when_a_later_step_fails(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    deps = dataclasses.replace(
        seeded.activities["github"].deps, store=FailingStore(seeded.store, "context")
    )
    call = StageCall(seeded.run_id, "prepare", {"trigger": seeded.trigger_ref})
    error = application_error(ReviewActivities(deps).prepare, call)
    assert error.type == "DescriptorError"
    assert error.non_retryable
    assert MARKER not in failure_text(error)
    assert seeded.github.in_progress == []
    (run,) = seeded.github.check_run_list
    assert run.conclusion == "failure"
    assert run.summary is not None
    assert "prepare" in run.summary


# ---------------------------------------------------------------- descriptor paths


def descriptor_for(seeded: SeededReview, refs: dict[str, str]) -> ContextDescriptor:
    found: ContextDescriptor = codec.load("context", seeded.store.get(refs["context"]))
    return found


def test_rebuild_takes_directories_only_from_the_checkouts_root(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    descriptor = descriptor_for(seeded, advance(seeded, "prepare"))
    root = tmp_path / "elsewhere"
    ctx = rebuild(descriptor, run_id=seeded.run_id, store=seeded.store, checkouts_root=root)
    # positive control: a valid descriptor yields the attempt's own directory
    assert ctx.head_dir == attempt_dir(root, seeded.run_id) / "head"
    assert ctx.merge_base_dir == attempt_dir(root, seeded.run_id) / "merge_base"
    assert ctx.default_branch_dir == attempt_dir(root, seeded.run_id) / "default"
    assert ctx.artifact_dir == attempt_dir(root, seeded.run_id) / "artifacts"

    for name in ("../x", "/etc", "head/../../x", ""):
        bad = dataclasses.replace(descriptor, trees=(name,))
        with pytest.raises(DescriptorError):
            rebuild(bad, run_id=seeded.run_id, store=seeded.store, checkouts_root=root)


def test_rebuild_refuses_a_descriptor_of_another_run(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    descriptor = descriptor_for(seeded, advance(seeded, "prepare"))
    other = dataclasses.replace(descriptor.pr, attempt=9)
    bad = dataclasses.replace(descriptor, pr=other)
    with pytest.raises(DescriptorError):
        rebuild(bad, run_id=seeded.run_id, store=seeded.store, checkouts_root=tmp_path)
    assert descriptor.pr.run_id == seeded.run_id


def test_an_unparseable_manifest_becomes_no_manifest(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER, manifest_text="not: [a valid manifest")
    descriptor = descriptor_for(seeded, advance(seeded, "prepare"))
    assert descriptor.manifest_ref is not None
    ctx = rebuild(descriptor, run_id=seeded.run_id, store=seeded.store, checkouts_root=tmp_path)
    assert ctx.manifest is None


# ---------------------------------------------------------------- port isolation


def test_a_queue_refuses_ports_it_does_not_need(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    store, audit = seeded.store, seeded.sink
    with pytest.raises(ValueError, match="github"):
        deps_for_queue(
            "scan", store=store, audit=audit, checkouts_root=tmp_path, github=seeded.github
        )
    with pytest.raises(ValueError, match="state"):
        deps_for_queue("llm", store=store, audit=audit, checkouts_root=tmp_path, state=seeded.state)
    with pytest.raises(ValueError, match="queue"):
        deps_for_queue("nope", store=store, audit=audit, checkouts_root=tmp_path)
    # positive control: the port its own queue needs is accepted
    deps = deps_for_queue(
        "github", store=store, audit=audit, checkouts_root=tmp_path, github=seeded.github
    )
    assert deps.github is seeded.github


def test_a_worker_without_a_port_fails_with_port_not_available(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    refs = advance(seeded, "conclude")
    scan_worker = seeded.activities["scan"]
    llm_worker = seeded.activities["llm"]
    for activities, stage in (
        (scan_worker, "check_eligibility"),
        (scan_worker, "verify"),
        (llm_worker, "verify_patch"),
        (llm_worker, "conclude"),
    ):
        call = StageCall(seeded.run_id, stage, {key: refs[key] for key in STAGE_REFS[stage]})
        error = application_error(activities.methods()[stage], call)
        assert error.type == "PortNotAvailable", stage
        assert error.non_retryable


def test_each_queue_registers_only_its_own_activities(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    seen: list[str] = []
    for key, activities in seeded.activities.items():
        names = [method.__name__ for method in activities.for_queue(key)]
        assert names == [n for n, queue in ACTIVITY_QUEUES.items() if queue == key]
        seen += names
        for method in activities.for_queue(key):
            assert hasattr(method, "__temporal_activity_definition")
    assert sorted(seen) == sorted(ACTIVITY_QUEUES)
    assert len(seen) == 14


class FlakyAudit:
    """An audit ledger whose first ``emit`` fails, as a transient storage error would."""

    def __init__(self, inner: LedgerAuditSink) -> None:
        self._inner = inner
        self.failed = False

    def emit(self, draft: AuditEventDraft) -> AuditEvent:
        if not self.failed:
            self.failed = True
            raise OSError("transient")
        return self._inner.emit(draft)

    def stored(self, chain_id: str) -> tuple[str, ...]:
        return self._inner.stored(chain_id)

    def finish_chain(self, chain_id: str) -> AuditEvent:
        return self._inner.finish_chain(chain_id)


def test_a_prepare_that_fails_after_creating_the_check_run_and_is_retried_leaves_one(
    tmp_path: Path,
) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    flaky = ReviewActivities(
        deps_for_queue(
            "github",
            store=seeded.store,
            audit=FlakyAudit(seeded.sink),
            checkouts_root=seeded.checkouts_root,
            github=seeded.github,
            state=seeded.state,
            service=seeded.config,
        )
    )
    call = StageCall(seeded.run_id, "prepare", {"trigger": seeded.trigger_ref})
    error = application_error(flaky.prepare, call)
    assert not error.non_retryable
    assert len(seeded.github.check_run_list) == 1  # created before the failure
    result = flaky.prepare(call)
    assert result.status == "completed"
    assert len(seeded.github.check_run_list) == 1
    assert len(seeded.github.in_progress) == 1


@pytest.mark.parametrize(
    "cancellation", [asyncio.CancelledError(), temporal_exceptions.CancelledError("cancelled")]
)
def test_a_cancellation_inside_a_stage_is_not_turned_into_an_application_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cancellation: BaseException
) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    refs = advance(seeded, "prepare")

    def cancelled(*args: object) -> None:
        del args
        raise cancellation

    monkeypatch.setattr(stages, "scan", cancelled)
    call = StageCall(seeded.run_id, "scan", {"context": refs["context"]})
    with pytest.raises(type(cancellation)) as caught:
        seeded.activities["scan"].scan(call)
    assert caught.value is cancellation
