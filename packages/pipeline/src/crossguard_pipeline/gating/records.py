"""Decision records, and the audit event each of them names.

Every value here is written by code: row ids, enum values, ids the gate holds,
check names and results. A record is built, and so checked against the
contract, before its event is emitted; it then takes the id the sink minted.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from types import MappingProxyType
from uuid import UUID

from pydantic import JsonValue, TypeAdapter, ValidationError

from crossguard_contracts import (
    Check,
    Conclusion,
    DecisionRecord,
    Evidence,
    Finding,
    Identifier,
    Subject,
    SubjectKind,
    Surface,
)

from ..run_audit import RunAudit
from .table import ROWS, Row, RowOutcome

CONCLUSION_RULE_ID = "gate.conclusion"
"""The ``rule_id`` of the run's own record."""

_NOT_EMITTED = UUID(int=0)
"""Stands in for the event id until the event has been emitted."""

_IDENTIFIER: TypeAdapter[str] = TypeAdapter(Identifier)

_RUN_WOULD_CHANGE_IF: Mapping[Conclusion, str] = MappingProxyType(
    {
        Conclusion.FAILURE: (
            "every blocking finding were resolved by a change or, where the table allows it, "
            "by a waiver"
        ),
        Conclusion.ACTION_REQUIRED: "an approver approved every finding that needs a person",
        Conclusion.NEUTRAL: "no advisory finding were left",
        Conclusion.SUCCESS: "a new finding resolved to anything but ok",
    }
)


def _fits_identifier(text: str) -> bool:
    try:
        _IDENTIFIER.validate_python(text)
    except ValidationError:
        return False
    return True


def subject_id(kind: SubjectKind, raw: str) -> str:
    """``raw``, or a digest of it when the contract would refuse it as an id.

    A run id holds the repository name and a finding id may come from another
    stage, so an odd one must not stop the gate from recording its decision.
    """
    if _fits_identifier(raw):
        return raw
    digest = hashlib.sha256(raw.encode("utf-8", errors="backslashreplace")).hexdigest()
    return f"{kind.value}-sha256:{digest}"


def error_outcome(error: Exception) -> RowOutcome:
    """The blocking row for a finding whose resolution raised.

    Only the exception's type is named: its text can hold input of the pull request.
    """
    name = f"exception.{type(error).__name__}"
    if not _fits_identifier(name):
        name = "exception.unnamed"
    return RowOutcome(Row.ERROR, checks=(Check(name=name, passed=False),))


def _evidence(finding: Finding) -> list[Evidence]:
    if finding.file is None or finding.lines is None:
        return []
    return [Evidence(file=finding.file, lines=finding.lines)]


def finding_record(finding: Finding, outcome: RowOutcome) -> DecisionRecord:
    """The record of one finding, still without its event id."""
    rule = ROWS[outcome.row]
    return DecisionRecord(
        decision=rule.resolution,
        rule_id=outcome.row.value,
        subject=Subject(
            kind=SubjectKind.FINDING, id=subject_id(SubjectKind.FINDING, finding.finding_id)
        ),
        evidence=_evidence(finding),
        checks=list(outcome.checks),
        would_change_if=rule.would_change_if,
        audit_event_id=_NOT_EMITTED,
    )


def error_record(finding: Finding, outcome: RowOutcome) -> DecisionRecord:
    """The record for a finding whose own record could not be built: its id, row and checks."""
    rule = ROWS[outcome.row]
    return DecisionRecord(
        decision=rule.resolution,
        rule_id=outcome.row.value,
        subject=Subject(
            kind=SubjectKind.FINDING, id=subject_id(SubjectKind.FINDING, finding.finding_id)
        ),
        checks=list(outcome.checks),
        would_change_if=rule.would_change_if,
        audit_event_id=_NOT_EMITTED,
    )


def run_record_draft(run_id: str, conclusion: Conclusion) -> DecisionRecord:
    """The record of the run's conclusion, still without its event id."""
    return DecisionRecord(
        decision=conclusion,
        rule_id=CONCLUSION_RULE_ID,
        subject=Subject(kind=SubjectKind.RUN, id=subject_id(SubjectKind.RUN, run_id)),
        would_change_if=_RUN_WOULD_CHANGE_IF[conclusion],
        audit_event_id=_NOT_EMITTED,
    )


def decision_body(record: DecisionRecord) -> dict[str, JsonValue]:
    """The part of a record that goes into its audit event.

    With the event's own id added as ``audit_event_id`` it validates as a
    ``DecisionRecord``, so one reader serves the gate's and the harness's
    events. It leaves out check details, evidence, patches and model ids.
    """
    checks: list[JsonValue] = [{"name": c.name, "passed": c.passed} for c in record.checks]
    return {
        "subject": {"kind": record.subject.kind.value, "id": record.subject.id},
        "decision": record.decision.value,
        "rule_id": record.rule_id,
        "checks": checks,
        "would_change_if": record.would_change_if,
    }


def emit_decision(
    audit: RunAudit, record: DecisionRecord, extra: Mapping[str, JsonValue]
) -> DecisionRecord:
    """Emit the record's event and return the record with that event's id.

    A failure of the sink goes to the caller: a decision without a stored event
    is not reported as decided.
    """
    body: dict[str, JsonValue] = {
        "stage": "gate",
        "decision_record": decision_body(record),
        **extra,
    }
    event = audit.emit(Surface.DECISION, body)
    return record.model_copy(update={"audit_event_id": event.event_id})
