"""One finding from the recorded webhook to a record and an event on the run's chain."""

from __future__ import annotations

import importlib
from dataclasses import replace
from uuid import UUID

import pytest

from crossguard_contracts import (
    AuditEvent,
    AuditEventDraft,
    Conclusion,
    DecisionRecord,
    Eligibility,
    Finding,
    IneligibleReason,
    Resolution,
    SubjectKind,
    Surface,
)
from crossguard_pipeline import (
    PullRequestRef,
    ReviewContext,
    ReviewOutcome,
    RunAudit,
    TriageResult,
    VerifyResult,
    run_review,
)
from crossguard_pipeline.stages import gate, manifest_checks
from crossguard_pipeline.types import CorroborationResult, GateResult
from crossguard_testkit import RecordingAuditSink, skeleton_ports
from crossguard_testkit.fixtures import load_webhook

LEDGER_HEAD = "cd" * 32
MARKER = "zz-marker-text-zz"


def _ctx(attempt: int = 1) -> ReviewContext:
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    return ReviewContext(pr=replace(pr, attempt=attempt), manifest=None)


def _run(sink: RecordingAuditSink) -> ReviewOutcome:
    return run_review(_ctx(), skeleton_ports(audit=sink))


def _gate(ctx: ReviewContext, audit: RunAudit | None = None) -> GateResult:
    triaged = TriageResult(findings=manifest_checks(ctx))
    ineligible = Eligibility(eligible=False, reasons=[IneligibleReason.NOT_EVALUATED])
    if audit is None:
        return gate(ctx, triaged, ineligible, VerifyResult(), CorroborationResult(), ())
    return gate(ctx, triaged, ineligible, VerifyResult(), CorroborationResult(), (), audit=audit)


def test_a_missing_manifest_fails_the_run_under_its_own_row() -> None:
    record = _run(RecordingAuditSink()).record
    assert record.would_conclude is Conclusion.FAILURE
    assert record.published_conclusion is Conclusion.FAILURE
    (finding,) = record.findings
    decided = record.decisions[0]
    assert decided.rule_id == "gate.manifest-missing"
    assert decided.decision is Resolution.BLOCKING
    assert (decided.subject.kind, decided.subject.id) == (SubjectKind.FINDING, finding.finding_id)
    assert finding.resolution is Resolution.BLOCKING


def test_the_last_record_is_about_the_run() -> None:
    record = _run(RecordingAuditSink()).record
    assert len(record.decisions) == 2
    last = record.decisions[-1]
    assert (last.subject.kind, last.subject.id) == (SubjectKind.RUN, _ctx().pr.run_id)
    assert last.rule_id == "gate.conclusion"
    assert last.decision is Conclusion.FAILURE


def test_each_record_names_an_event_on_the_run_chain() -> None:
    sink = RecordingAuditSink()
    record = _run(sink).record
    events = {e.event_id: e for e in sink.events if e.surface is Surface.DECISION}
    assert len(events) == len(record.decisions) == 2
    for decided in record.decisions:
        event = events[decided.audit_event_id]
        assert event.chain_id == record.run_id
        body = event.body["decision_record"]
        assert isinstance(body, dict)
        read_back = DecisionRecord.model_validate({**body, "audit_event_id": event.event_id})
        assert read_back.subject == decided.subject
        assert read_back.decision is decided.decision
        assert read_back.rule_id == decided.rule_id


def test_the_chain_holds_thirteen_events_with_the_run_decision_last_but_one() -> None:
    sink = RecordingAuditSink()
    record = _run(sink).record
    assert sink.chain_is_intact()
    assert len(sink.events) == 13
    surfaces = [e.surface for e in sink.events]
    assert surfaces.count(Surface.OPERATIONAL) == 11
    assert surfaces.count(Surface.DECISION) == 2
    assert sink.events[-2].event_id == record.decisions[-1].audit_event_id
    assert sink.events[-2].body["would_conclude"] == "failure"
    assert sink.events[-2].body["published_conclusion"] == "failure"
    assert sink.events[-2].body["shadow"] is False


class _LedgerSink(RecordingAuditSink):
    def __init__(self, head: str | None) -> None:
        super().__init__()
        self._ledger_head = head

    def ledger_head(self) -> str | None:
        return self._ledger_head


def test_ledger_head_comes_from_a_sink_that_offers_it_and_from_nothing_else() -> None:
    known, empty, plain = _LedgerSink(LEDGER_HEAD), _LedgerSink(None), RecordingAuditSink()
    assert _run(known).record.ledger_head == LEDGER_HEAD
    assert _run(empty).record.ledger_head is None
    assert _run(plain).record.ledger_head is None
    assert LEDGER_HEAD not in {e.hash for e in known.events}


def test_without_an_audit_helper_ids_are_repeatable_and_name_no_stored_event() -> None:
    result = _gate(_ctx())
    ids = [r.audit_event_id for r in result.decisions]
    assert len(set(ids)) == len(ids) == 2
    assert all(isinstance(i, UUID) and i.version == 7 for i in ids)
    assert all(i.int >> 80 == 0 for i in ids)
    assert _gate(_ctx()) == result
    other = {r.audit_event_id for r in _gate(_ctx(attempt=2)).decisions}
    assert other.isdisjoint(ids)


class _FullDisk(Exception):
    pass


class _FailingSink(RecordingAuditSink):
    """Stores ``decisions`` decision events and raises on the next one."""

    def __init__(self, error: Exception, *, decisions: int) -> None:
        super().__init__()
        self._error = error
        self._left = decisions

    def emit(self, draft: AuditEventDraft) -> AuditEvent:
        if draft.surface is Surface.DECISION:
            if self._left == 0:
                raise self._error
            self._left -= 1
        return super().emit(draft)


@pytest.mark.parametrize("decisions", [0, 1])
def test_a_failure_of_the_sink_comes_out_of_the_gate(decisions: int) -> None:
    error = _FullDisk("no space")
    ctx = _ctx()
    audit = RunAudit(ctx, _FailingSink(error, decisions=decisions), component="test")
    with pytest.raises(_FullDisk) as caught:
        _gate(ctx, audit)
    assert caught.value is error


def test_an_error_while_resolving_a_finding_is_blocking_and_names_only_its_type(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(finding: Finding, inputs: object) -> object:
        raise RuntimeError(MARKER)

    module = importlib.import_module("crossguard_pipeline.stages.gate")
    monkeypatch.setattr(module, "resolve_row", broken)
    sink = RecordingAuditSink()
    record = _run(sink).record
    assert record.would_conclude is Conclusion.FAILURE
    decided = record.decisions[0]
    assert decided.rule_id == "gate.error"
    assert decided.decision is Resolution.BLOCKING
    assert [(c.name, c.passed) for c in decided.checks] == [("exception.RuntimeError", False)]
    assert MARKER not in record.model_dump_json()
    assert all(MARKER not in e.to_stored_json() for e in sink.events)
