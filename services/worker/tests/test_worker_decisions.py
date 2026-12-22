"""The worker's decision records name stored events, also when the gate or ``conclude`` repeats.

No Temporal server: the activities are called by hand, or behind ``serve`` of the retry tests.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from pathlib import Path

import pytest
from pydantic import JsonValue
from temporalio.exceptions import ApplicationError

from crossguard_api.context import build_context
from crossguard_api.github_port import IssueComment
from crossguard_api.ports import PortsFactory
from crossguard_audit import LedgerAuditSink, MemoryChainStore
from crossguard_contracts import (
    AuditEvent,
    AuditEventDraft,
    DecisionRecord,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    RunRecord,
    Severity,
    Surface,
)
from crossguard_pipeline import CoverageEntry, Ports, ScanResult, run_review, stages
from crossguard_pipeline.scanning.ledger import NOT_PYTHON_NOTE
from crossguard_testkit import examples
from crossguard_worker.activities import ReviewActivities
from crossguard_worker.messages import (
    ACTIVITY_QUEUES,
    REVIEW_ORDER,
    STAGE_OUTPUT,
    STAGE_REFS,
    StageCall,
    StageResult,
)
from crossguard_worker.testing import REPO, SeededReview, call_stage, run_by_hand, seeded_review

from .test_worker_retries import conclusion_of, serve

MARKER = "marker-91ac3e"
APPROVER = 333
MANIFEST = f"gate:\n  mode: enforce\n  waiver_approvers: [{APPROVER}]\n"
# a recognised key: the stored body differs from the draft that the gate hands over
KEY_IN_ID = "ghp_" + "A" * 36


def found(finding_id: str, **update: object) -> Finding:
    values = {"finding_id": finding_id, "resolution": None, "resolution_reason": None, **update}
    return examples.finding().model_copy(update=values)


SCANNED = ScanResult(
    findings=(
        found("high:0"),
        found("low:0", severity=Severity.LOW),
        found(
            "gap:0",
            kind=FindingKind.FILE_NOT_ANALYSED,
            finding_class=FindingClass.POLICY,
            source=FindingSource.COVERAGE,
        ),
        found(KEY_IN_ID),
    ),
    coverage=(
        CoverageEntry("web/app.ts", ("gitleaks",), note=NOT_PYTHON_NOTE),
        CoverageEntry("data/blob.bin", (), ("gitleaks",), "over-size-cap"),
    ),
    files_not_analysed=("web/app.ts",),
)


@pytest.fixture(autouse=True)
def no_scanner(monkeypatch: pytest.MonkeyPatch) -> None:
    def scan(*_: object, **__: object) -> ScanResult:
        return SCANNED

    monkeypatch.setattr(stages, "scan", scan)


def review(root: Path) -> SeededReview:
    seeded = seeded_review(root, marker=MARKER, manifest_text=MANIFEST)
    for number, author, target in ((2, APPROVER, "high:0"), (3, 222, "low:0")):
        text = f"/crossguard waive {target} accepted for now"
        seeded.github.add_comment(REPO, seeded.pr.pr_number, IssueComment(number, author, text))
    return seeded


@pytest.fixture
def seeded(tmp_path: Path) -> SeededReview:
    return review(tmp_path)


def up_to(seeded: SeededReview, stage: str) -> StageCall:
    """Run every stage before ``stage`` and return the call for ``stage``."""
    refs = {"trigger": seeded.trigger_ref}
    for name in REVIEW_ORDER[: REVIEW_ORDER.index(stage)]:
        refs[STAGE_OUTPUT[name]] = call_stage(seeded, name, refs)[1].ref or ""
    return StageCall(seeded.run_id, stage, {key: refs[key] for key in STAGE_REFS[stage]})


def error_of(seeded: SeededReview, call: StageCall) -> ApplicationError:
    method = seeded.activities[ACTIVITY_QUEUES[call.stage]].methods()[call.stage]
    with pytest.raises(ApplicationError) as caught:
        method(call)
    return caught.value


def gate_events(sink: LedgerAuditSink, run_id: str) -> list[AuditEvent]:
    events = [AuditEvent.model_validate_json(text) for text in sink.stored(run_id)]
    return [event for event in events if event.body.get("stage") == "gate"]


def record_of(seeded: SeededReview) -> RunRecord:
    text = seeded.state.run_record(seeded.run_id)
    assert text is not None
    return RunRecord.model_validate_json(text)


def assert_each_names_its_event(
    decisions: Sequence[DecisionRecord], sink: LedgerAuditSink, run_id: str
) -> None:
    """One event for each decision, in the same order, with that decision as its body."""
    assert sink.chain_is_intact(run_id)
    events = [e for e in gate_events(sink, run_id) if "decision_record" in e.body]
    assert [e.event_id for e in events] == [d.audit_event_id for d in decisions]
    for event, decision in zip(events, decisions, strict=True):
        body = event.body["decision_record"]
        assert isinstance(body, dict)
        subject = body["subject"]
        assert isinstance(subject, dict)
        if KEY_IN_ID in decision.subject.id:
            assert subject["id"] == "[REDACTED:github_token]"
        else:
            assert subject["id"] == decision.subject.id
        assert body["decision"] == decision.decision.value
        assert body["rule_id"] == decision.rule_id


class FailingAudit:
    """An audit sink that fails at the ``nth`` decision it is handed, ``times`` times."""

    def __init__(self, inner: LedgerAuditSink, nth: int, times: int) -> None:
        self._inner = inner
        self._left_before = nth - 1
        self._times = times

    def emit(self, draft: AuditEventDraft) -> AuditEvent:
        if "decision_record" in draft.body and self._times:
            if not self._left_before:
                self._times -= 1
                raise OSError(MARKER)
            self._left_before -= 1
        return self._inner.emit(draft)

    def stored(self, chain_id: str) -> tuple[str, ...]:
        return self._inner.stored(chain_id)

    def finish_chain(self, chain_id: str) -> AuditEvent:
        return self._inner.finish_chain(chain_id)


def fail_audit(seeded: SeededReview, nth: int, times: int) -> None:
    held = seeded.activities["scan"].deps
    audit = FailingAudit(seeded.sink, nth, times)
    seeded.activities["scan"] = ReviewActivities(dataclasses.replace(held, audit=audit))


def results_stored(seeded: SeededReview) -> int:
    return sum(kind == "gate" for kind, _ in seeded.blobs.values())


# ---------------------------------------------------------------- both drivers


def test_the_worker_and_the_one_shot_driver_decide_and_record_the_same(tmp_path: Path) -> None:
    worker, other = review(tmp_path / "worker"), review(tmp_path / "other")
    run_by_hand(worker)
    sink = LedgerAuditSink(MemoryChainStore())
    ctx = build_context(other.pr, other.github, other.config, other.config.workdir)
    factory = PortsFactory()
    one_shot = run_review(
        ctx, Ports(llm=factory.llm(), github=other.github, sandbox=factory.sandbox(), audit=sink)
    ).record

    record = record_of(worker)
    unset = {"decisions": {"__all__": {"audit_event_id"}}}
    assert record.model_dump(exclude=unset) == one_shot.model_dump(exclude=unset)
    assert {"gate.waived", "gate.sast-low-open", "gate.coverage-gap"} <= {
        d.rule_id for d in record.decisions
    }
    assert_each_names_its_event(record.decisions, worker.sink, worker.run_id)
    assert_each_names_its_event(one_shot.decisions, sink, worker.run_id)
    bodies = [e.body for e in gate_events(worker.sink, worker.run_id)]
    assert bodies == [e.body for e in gate_events(sink, worker.run_id)]
    assert bodies[0]["ignored"] == "command"  # the comment of someone who is no approver

    (mine,), (theirs,) = worker.github.check_run_list, other.github.check_run_list
    assert (mine.conclusion, mine.summary) == (theirs.conclusion, theirs.summary)
    assert mine.summary is not None
    assert "web/app.ts" in mine.summary and "data/blob.bin" in mine.summary
    assert "No entry of the secret-scan ledger" not in mine.summary


# ---------------------------------------------------------------- the audit store fails


@pytest.mark.parametrize("nth", [1, 3])
def test_a_gate_whose_event_cannot_be_stored_has_no_result_until_it_can(
    seeded: SeededReview, nth: int
) -> None:
    call = up_to(seeded, "gate")
    fail_audit(seeded, nth, times=1)
    error = error_of(seeded, call)
    assert (error.type, error.non_retryable) == ("OSError", False)
    assert results_stored(seeded) == 0
    first = gate_events(seeded.sink, seeded.run_id)
    assert len([e for e in first if "decision_record" in e.body]) == nth - 1

    ran, result = serve(seeded)
    assert (result.status, ran["gate"]) == ("completed", 1)
    after = gate_events(seeded.sink, seeded.run_id)
    assert after[: len(first)] == first
    assert_each_names_its_event(record_of(seeded).decisions, seeded.sink, seeded.run_id)


def test_an_audit_store_that_stays_down_ends_as_one_failed_check(seeded: SeededReview) -> None:
    fail_audit(seeded, 2, times=100)
    ran, result = serve(seeded)
    assert (result.status, ran["gate"], ran["abort"]) == ("failed", 5, 1)
    conclusion, summary = conclusion_of(seeded)
    assert conclusion == "failure"
    assert "could not be completed" in summary and MARKER not in summary
    assert results_stored(seeded) == 0
    assert seeded.state.run_record(seeded.run_id) is None


# ---------------------------------------------------------------- the gate repeats


def test_a_gate_repeated_after_a_full_run_stores_nothing_new(seeded: SeededReview) -> None:
    call = up_to(seeded, "gate")
    gate = seeded.activities["scan"].gate
    first = gate(call)
    stored = seeded.sink.stored(seeded.run_id)
    assert gate(call) == first
    assert seeded.sink.stored(seeded.run_id) == stored
    assert results_stored(seeded) == 1


def event_like(event: AuditEvent, body: dict[str, JsonValue]) -> AuditEventDraft:
    return AuditEventDraft(
        ts=event.ts,
        surface=Surface.DECISION,
        trace_id=event.trace_id,
        span_id=event.span_id,
        run_id=event.run_id,
        repo=event.repo,
        component=event.component,
        body=body,
        chain_id=event.chain_id,
    )


def test_a_stored_decision_that_says_something_else_is_refused_and_not_retried(
    seeded: SeededReview, tmp_path: Path
) -> None:
    other = review(tmp_path / "other")
    run_by_hand(other)
    events = gate_events(other.sink, other.run_id)
    at = next(i for i, e in enumerate(events) if "decision_record" in e.body)
    call = up_to(seeded, "gate")
    for event in events[:at]:
        seeded.sink.emit(event_like(event, event.body))
    decided = events[at].body["decision_record"]
    assert isinstance(decided, dict)
    changed: dict[str, JsonValue] = {**events[at].body, "decision_record": {**decided}}
    changed["decision_record"] = {**decided, "decision": "ok"}
    seeded.sink.emit(event_like(events[at], changed))
    before = seeded.sink.stored(seeded.run_id)

    error = error_of(seeded, call)
    assert (error.type, error.non_retryable) == ("DecisionConflict", True)
    assert seeded.sink.stored(seeded.run_id) == before
    assert results_stored(seeded) == 0


def test_a_gate_beside_a_late_try_that_also_stored_its_events_has_no_result(
    seeded: SeededReview, monkeypatch: pytest.MonkeyPatch
) -> None:
    call = up_to(seeded, "gate")
    gate, real = seeded.activities["scan"].gate, stages.gate

    def overtaken(*args: object, **kwargs: object) -> object:
        monkeypatch.setattr(stages, "gate", real)
        gate(call)  # another try, after this one has read the chain
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(stages, "gate", overtaken)
    error = error_of(seeded, call)
    assert (error.type, error.non_retryable) == ("DecisionConflict", True)


# ---------------------------------------------------------------- conclude repeats


def finish_another_chain(seeded: SeededReview, chain_id: str) -> None:
    event = AuditEvent.model_validate_json(seeded.sink.stored(seeded.run_id)[0])
    draft = event_like(event, {"stage": "attempt"})
    seeded.sink.emit(draft.model_copy(update={"chain_id": chain_id}))
    seeded.sink.finish_chain(chain_id)


@pytest.mark.parametrize("empty_at_first", [True, False])
def test_a_repeated_conclude_keeps_the_record_when_the_ledger_has_moved(
    seeded: SeededReview, empty_at_first: bool
) -> None:
    call = up_to(seeded, "conclude")
    if not empty_at_first:
        finish_another_chain(seeded, "chain-a")
    head = seeded.sink.ledger_head()
    conclude = seeded.activities["github"].conclude
    first = conclude(call)
    stored = seeded.state.run_record(seeded.run_id)
    assert record_of(seeded).ledger_head == head
    finish_another_chain(seeded, "chain-b")
    assert seeded.sink.ledger_head() != head

    assert conclude(call) == first
    assert seeded.state.run_record(seeded.run_id) == stored
    assert sum(kind == "record" for kind, _ in seeded.blobs.values()) == 1
    assert seeded.github.calls.count("conclude_check_run") == 1


def test_a_stored_record_that_says_something_else_is_refused(seeded: SeededReview) -> None:
    call = up_to(seeded, "conclude")
    assert isinstance(seeded.activities["github"].conclude(call), StageResult)
    other = record_of(seeded).model_copy(update={"files_not_analysed": []})
    seeded.state.save_run_record(other)
    error = error_of(seeded, call)
    assert (error.type, error.non_retryable) == ("DecisionConflict", True)
    assert record_of(seeded) == other
