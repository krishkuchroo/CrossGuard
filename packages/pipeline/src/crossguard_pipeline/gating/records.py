"""Decision records, and the audit event each of them names.

Every value here is written by code: row ids, enum values, ids the gate holds,
check names and results. A record is built, and so checked against the
contract, before its event is emitted; it then takes the id the sink minted.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from types import MappingProxyType
from uuid import UUID

from pydantic import JsonValue, TypeAdapter, ValidationError

from crossguard_contracts import (
    Check,
    Conclusion,
    CorroborationCheck,
    DecisionRecord,
    Evidence,
    Finding,
    FindingVerdict,
    Identifier,
    Resolution,
    ReviewCommand,
    ReviewCommandKind,
    Subject,
    SubjectKind,
    Surface,
    VerdictEnvelope,
    Waiver,
)

from ..run_audit import RunAudit
from ..types import NotSent, NotSentReason
from ..verifier.options import MAX_CHUNKS
from .commands import IgnoredCommand, IgnoredReason
from .patches import AssignedPatch, IgnoredInput, IgnoredInputReason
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
    """The finding's own location, without a quote.

    The only text that could fill ``quote`` is a model's. It belongs to the place
    the model cited, not to this one, and it can hold a key that another tool
    flagged on the same line. It stays in the run record's verdict envelopes.
    """
    if finding.file is None or finding.lines is None:
        return []
    return [Evidence(file=finding.file, lines=finding.lines)]


_NET_NEW_ROWS = frozenset({Row.NET_NEW_BLOCKING, Row.NET_NEW_UNCONFIRMED, Row.NET_NEW_ADVISORY})


def _is_verdict(candidate: FindingVerdict, verdict: FindingVerdict) -> bool:
    return (
        candidate.finding_id == verdict.finding_id
        and candidate.disposition == verdict.disposition
        and candidate.reason_code == verdict.reason_code
    )


def _model_call(
    outcome: RowOutcome, envelopes: Sequence[VerdictEnvelope]
) -> tuple[str | None, str | None]:
    """Model id and prompt version behind a row, from what code wrote around the output.

    With a verdict: those of the first call that gave it. A net-new claim names
    no call, so it has them only when every call of the run used the same pair.
    """
    if outcome.verdict is not None:
        for envelope in envelopes:
            if any(_is_verdict(v, outcome.verdict) for v in envelope.verdict.verdicts):
                return envelope.model_id, envelope.prompt_version
    elif (outcome.table_row or outcome.row) in _NET_NEW_ROWS:
        calls = {(e.model_id, e.prompt_version) for e in envelopes}
        if len(calls) == 1:
            return calls.pop()
    return None, None


def finding_record(
    finding: Finding,
    outcome: RowOutcome,
    *,
    patch: AssignedPatch | None = None,
    proven: bool = False,
    envelopes: Sequence[VerdictEnvelope] = (),
    waiver: Waiver | None = None,
) -> DecisionRecord:
    """The record of one finding, still without its event id.

    A proof that holds is added to the checks here, after the row was decided,
    so it is never one of the checks a dismissal reads. ``waiver`` is the
    accepted command behind ``Row.WAIVED`` or ``Row.APPROVED``; its reason is a
    person's text and is stored here and nowhere else.
    """
    rule = ROWS[outcome.row]
    checks = list(outcome.checks)
    if proven:
        checks.append(Check(name=CorroborationCheck.C4_SANDBOX_PROOF.value, passed=True))
    model_id, prompt_version = _model_call(outcome, envelopes)
    verified = patch is not None and patch.release is not None
    return DecisionRecord(
        decision=rule.resolution,
        rule_id=outcome.row.value,
        subject=Subject(
            kind=SubjectKind.FINDING, id=subject_id(SubjectKind.FINDING, finding.finding_id)
        ),
        evidence=_evidence(finding),
        checks=checks,
        would_change_if=rule.would_change_if,
        model_id=model_id,
        prompt_version=prompt_version,
        accepted_patch=patch.proposal if patch is not None and verified else None,
        patch_release=patch.release if patch is not None else None,
        suggested_patch=patch.proposal if patch is not None and not verified else None,
        waiver=waiver,
        audit_event_id=_NOT_EMITTED,
    )


_NOT_SENT_CAUSES: Mapping[NotSentReason, str] = MappingProxyType(
    {
        NotSentReason.NOTHING_TO_SEND: "no line of a file could be sent to a model",
        NotSentReason.FILE_OVER_LIMIT: "a file was over the size limit of one request",
        NotSentReason.CHUNK_LIMIT: f"the input needed more than {MAX_CHUNKS} requests",
        NotSentReason.REMOVED_LINES: "lines that the pull request removed were not all shown",
        NotSentReason.ANSWER_OVER_CAP: "a part of a model's answer was too long to be read",
        NotSentReason.CLAIM_WITHOUT_LINES: (
            "a finding of the model's own is about a file that has no lines any more"
        ),
    }
)
"""The reasons for which a run asked no provider, or not about everything, in the
order they are named. The contract's reason for all of them is ``provider_failed``,
which does not say so."""


def not_sent_cause(not_sent: Iterable[NotSent]) -> str | None:
    """In fixed words, why the verify stage did not send everything; ``None``
    when none of the reasons above is among ``not_sent``.

    Only the reason of an entry is read. No finding id and no path is repeated,
    so the text holds nothing the pull request wrote.
    """
    present = {entry.reason for entry in not_sent}
    causes = [words for reason, words in _NOT_SENT_CAUSES.items() if reason in present]
    return " and ".join(causes) if causes else None


def with_cause(record: DecisionRecord, cause: str) -> DecisionRecord:
    """``record`` with ``cause`` after its row's sentence. ``cause`` is a text of
    ``not_sent_cause``; nothing else of the record changes."""
    sentence = f"{record.would_change_if}; this run obtained none because {cause}"
    return record.model_copy(update={"would_change_if": sentence})


def error_record(
    finding: Finding, outcome: RowOutcome, *, waiver: Waiver | None = None
) -> DecisionRecord:
    """The record for a finding whose own record could not be built: its id, row and checks."""
    bare = finding.model_copy(update={"file": None, "lines": None})
    return finding_record(bare, outcome, waiver=waiver)


def waiver_of(command: ReviewCommand) -> Waiver:
    """The accepted command as a decision record carries it."""
    return Waiver(
        kind=command.kind,
        approver_id=command.approver_id,
        reason=command.reason,
        comment_id=command.comment_id,
    )


def waived_outcome(outcome: RowOutcome, command: ReviewCommand) -> RowOutcome:
    """The outcome of a finding an accepted command resolved.

    The row the table gave it stays on the record as the first check, not
    passed, followed by that row's own checks.
    """
    row = Row.WAIVED if command.kind is ReviewCommandKind.WAIVE else Row.APPROVED
    kept = Check(name=outcome.row.value, passed=False)
    return RowOutcome(
        row, checks=(kept, *outcome.checks), verdict=outcome.verdict, table_row=outcome.row
    )


def _row_checks(rows: Sequence[Row]) -> list[Check]:
    """One check for each row that occurred, worst resolution first, then in table order."""
    if not rows:
        return [Check(name="no-new-findings", passed=True)]
    worst_first = (
        Resolution.BLOCKING,
        Resolution.NEEDS_PERSON,
        Resolution.ADVISORY,
        Resolution.OK,
    )
    counts = Counter(rows)
    return [
        Check(name=row.value, passed=resolution is Resolution.OK, detail=str(counts[row]))
        for resolution in worst_first
        for row in Row
        if row in counts and ROWS[row].resolution is resolution
    ]


def run_record_draft(
    run_id: str, conclusion: Conclusion, rows: Sequence[Row], notes: Sequence[Check] = ()
) -> DecisionRecord:
    """The record of the run's conclusion, still without its event id.

    ``rows`` holds the row of every new finding. ``detail`` of a check is how many
    findings fell in its row. ``notes`` are further lines, for commands that name
    no finding of the run (``ignored_command_checks``).
    """
    return DecisionRecord(
        decision=conclusion,
        rule_id=CONCLUSION_RULE_ID,
        subject=Subject(kind=SubjectKind.RUN, id=subject_id(SubjectKind.RUN, run_id)),
        checks=[*_row_checks(rows), *notes],
        would_change_if=_RUN_WOULD_CHANGE_IF[conclusion],
        audit_event_id=_NOT_EMITTED,
    )


def ignored_body(
    kind: IgnoredInput, reason: IgnoredInputReason, count: int
) -> dict[str, JsonValue]:
    """The event body for inputs the gate left out. It names no id: the input chose that."""
    return {"stage": "gate", "ignored": kind.value, "reason": reason.value, "count": count}


def ignored_command_body(item: IgnoredCommand) -> dict[str, JsonValue]:
    """The event body for a command that did not count.

    It holds the comment's kind, its author's id, its own id and the closed
    reason. The finding id the comment typed is added only when the run has a
    finding with that id; the reason text never is.
    """
    command = item.command
    body: dict[str, JsonValue] = {
        "stage": "gate",
        "ignored": "command",
        "kind": command.kind.value,
        "approver_id": command.approver_id,
        "comment_id": command.comment_id,
        "reason": item.reason.value,
    }
    if item.finding_held:
        body["finding_id"] = command.finding_id
    return body


IGNORED_COMMAND = "command-not-counted"
"""Starts the name of a line for commands that did not count. The kind of the
command and the reason follow, each after a dot."""


def ignored_command_checks(ignored: Iterable[IgnoredCommand]) -> list[Check]:
    """One line for each kind of command and reason, in enum order, with how many
    there were as the detail. Every word is an enum value or a number, so a
    comment, which anyone can write, adds at most ten lines and none of its text."""
    counts = Counter((item.command.kind, item.reason) for item in ignored)
    return [
        Check(
            name=f"{IGNORED_COMMAND}.{kind.value}.{reason.value}",
            passed=False,
            detail=str(counts[kind, reason]),
        )
        for kind in ReviewCommandKind
        for reason in IgnoredReason
        if counts[kind, reason]
    ]


def ignored_commands_left_out_body(count: int) -> dict[str, JsonValue]:
    """The one event for the commands past ``MAX_IGNORED_COMMAND_EVENTS``: how many."""
    return {"stage": "gate", "ignored": "command", "reason": "over_event_limit", "count": count}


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

    For a record with an accepted command the body also names the command by
    kind, author id and comment id, without its reason text.

    A failure of the sink goes to the caller: a decision without a stored event
    is not reported as decided.
    """
    body: dict[str, JsonValue] = {
        "stage": "gate",
        "decision_record": decision_body(record),
        **extra,
    }
    if record.waiver is not None:
        body["command"] = {
            "kind": record.waiver.kind.value,
            "approver_id": record.waiver.approver_id,
            "comment_id": record.waiver.comment_id,
        }
    event = audit.emit(Surface.DECISION, body)
    return record.model_copy(update={"audit_event_id": event.event_id})
