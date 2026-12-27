"""gate: resolutions and the conclusion. Code decides; the model never does.

The gate works in two passes. The first gives every new finding a row of the
table (``gating.table``). The second builds each finding's decision record,
emits its audit event and writes the row's resolution on the finding. The run's
own record comes last.

What it reads of a model's output: the ``disposition`` and ``reason_code``
enums, the names and results of the checks the corroboration code wrote, and a
cited rule id, which is only looked up in the default-branch manifest. A
model's prose, quotes and cited places reach no branch.

What it anchors on, and why the pull request cannot change it: the manifest is
``ctx.manifest``, read from the default branch; the floors of a dismissal are
constants of the contract; eligibility is recomputed in every run from the
GitHub API and the service's allowlist, and it is trusted over a result that
claims an analysis was obtained; the changed paths are the diff's own file
list, and more of them can only make an outcome stricter.

Approvals and waivers are the comments in ``ctx.commands``. Between the two
passes ``gating.commands`` says which of them count: only one whose author the
default-branch manifest names as an approver, on a finding the table resolved
as that kind of command may resolve. Such a finding becomes advisory under
``gate.waived`` or ``gate.approved``, with the table's row kept as the first
check and the command on its record. Every other command is one operational
event with a closed reason and changes nothing.

``gate.error`` and ``gate.unknown`` can be waived like every blocking finding
that is not a secret. The approver sees the row id and the check that names
what went wrong, and a refusal would leave no way to land the change (D-32).
A secret cannot be waived under any row.

Shadow mode changes what is published and nothing else: every finding is
resolved, every command judged and every record written as in an enforcing
run, ``would_conclude`` is the table's conclusion, and only
``published_conclusion`` is neutral (D-16).
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from uuid import UUID

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    AuditEvent,
    AuditEventDraft,
    Check,
    Conclusion,
    DecisionRecord,
    Eligibility,
    Finding,
    FindingClass,
    FindingKind,
    GateMode,
    Novelty,
    Resolution,
    ReviewCommand,
    ReviewCommandKind,
    Surface,
    VerdictEnvelope,
    match_any,
    seal_event,
)

from ..conformance.protected import changed_paths
from ..gating import (
    MAX_IGNORED_COMMAND_EVENTS,
    ROWS,
    GateInputs,
    HeldFindings,
    IgnoredCommand,
    IgnoredInput,
    IgnoredInputReason,
    IgnoredReason,
    PatchAssignment,
    Row,
    RowOutcome,
    assign_patches,
    emit_decision,
    error_outcome,
    error_record,
    finding_record,
    ignored_body,
    ignored_command_body,
    ignored_command_checks,
    ignored_commands_left_out_body,
    may_resolve,
    not_sent_cause,
    resolve_commands,
    resolve_row,
    run_record_draft,
    waived_outcome,
    waiver_of,
    with_cause,
)
from ..run_audit import RunAudit
from ..scanning.findings import build_findings, digest_text, fingerprint, policy_pending
from ..types import (
    CorroborationResult,
    GateResult,
    PatchVerification,
    ReviewContext,
    TriageResult,
    VerifyResult,
)

COMPONENT = "pipeline.gate"


class _UnstoredEvents:
    """The sink of a gate call that was given no audit helper. It keeps no event.

    The records still need an event id. A driver that retries the stage
    compares the results of its calls (the worker's
    ``test_a_stage_called_twice_stores_one_digest_and_emits_one_event`` holds the
    gate to that), so an id takes nothing from a clock or a random source: it is
    a UUIDv7 with a time of zero and, in its other bits, a digest of the chain
    id, the event's place in the call and its body. The zero time shows that the
    id names no stored event.
    """

    def __init__(self) -> None:
        self._seq = 0
        self._head: str | None = None

    def emit(self, draft: AuditEventDraft) -> AuditEvent:
        seed = json.dumps([draft.chain_id, self._seq, draft.body], sort_keys=True)
        event = seal_event(
            draft, seq=self._seq, prev_hash=self._head, event_id=_unstored_event_id(seed)
        )
        self._seq += 1
        self._head = event.hash
        return event


def _unstored_event_id(seed: str) -> UUID:
    bits = int.from_bytes(hashlib.sha256(seed.encode("utf-8")).digest()[:10], "big")
    high, low = bits >> 68, bits & ((1 << 62) - 1)
    return UUID(int=(0x7 << 76) | (high << 64) | (0b10 << 62) | low)


def _is_new(finding: Finding) -> bool:
    return finding.novelty is not Novelty.PRE_EXISTING


def conclude(findings: tuple[Finding, ...]) -> Conclusion:
    """The worst resolution of a new finding decides (spec 5.2 step 8).

    Pre-existing findings have no say. A new finding without a resolution is a
    failure.
    """
    resolutions = {f.resolution for f in findings if _is_new(f)}
    if Resolution.BLOCKING in resolutions or None in resolutions:
        return Conclusion.FAILURE
    if Resolution.NEEDS_PERSON in resolutions:
        return Conclusion.ACTION_REQUIRED
    if Resolution.ADVISORY in resolutions:
        return Conclusion.NEUTRAL
    return Conclusion.SUCCESS


def _not_obtained_reason(
    eligibility: Eligibility, verified: VerifyResult, corroborated: CorroborationResult
) -> AnalysisNotObtainedReason | None:
    """Why the run has no analysis; ``None`` when it has one.

    Eligibility is trusted over the result: an ineligible run that says it
    obtained an analysis, or hands over verdicts, has none.
    """
    claimed = verified.obtained or bool(corroborated.verdicts)
    if claimed and not eligibility.eligible:
        return AnalysisNotObtainedReason.INELIGIBLE
    return verified.not_obtained_reason


def _approval_path_touched(ctx: ReviewContext) -> bool:
    """Whether a changed path, or the old name of a rename, needs a person's approval.

    Anchor: the patterns are the default-branch manifest's. A path that cannot
    be matched counts as touched.
    """
    if ctx.manifest is None:
        return False
    try:
        patterns = ctx.manifest.human_approval_paths
        return any(match_any(patterns, path) for path in changed_paths(ctx.changed_files))
    except Exception:
        return True


def _analysis_not_obtained(ctx: ReviewContext, reason: AnalysisNotObtainedReason) -> Finding:
    """The finding of a run whose model analysis was called for and not obtained.

    Its id holds the head commit, so an approval of it does not carry over to
    another commit.
    """
    kind = FindingKind.ANALYSIS_NOT_OBTAINED
    pending = policy_pending(
        kind, tool="crossguard", rule_id=f"analysis-not-obtained.{reason.value}"
    )
    content = json.dumps([kind.value, reason.value, ctx.pr.head_sha])
    bound = fingerprint(pending.tool, pending.rule_id, "", digest_text(content))
    (finding,) = build_findings((replace(pending, fingerprint=bound),))
    return finding


def _grouped[T](entries: Iterable[tuple[str, T]]) -> dict[str, tuple[T, ...]]:
    lists: dict[str, list[T]] = {}
    for finding_id, entry in entries:
        lists.setdefault(finding_id, []).append(entry)
    return {finding_id: tuple(found) for finding_id, found in lists.items()}


def _outcome(finding: Finding, inputs: GateInputs) -> RowOutcome:
    try:
        return resolve_row(finding, inputs)
    except Exception as error:
        return error_outcome(error)


def _ignored_verdicts(
    corroborated: CorroborationResult, held: HeldFindings, *, eligible: bool
) -> Counter[tuple[IgnoredInput, IgnoredInputReason]]:
    """Verdicts that count for nothing: all of them in an ineligible run."""
    ignored: Counter[tuple[IgnoredInput, IgnoredInputReason]] = Counter()
    for entry in corroborated.verdicts:
        refusal = (
            held.refusal(entry.verdict.finding_id) if eligible else IgnoredInputReason.INELIGIBLE
        )
        if refusal is not None:
            ignored[IgnoredInput.VERDICT, refusal] += 1
    return ignored


def _emit_ignored(
    audit: RunAudit, ignored: Mapping[tuple[IgnoredInput, IgnoredInputReason], int]
) -> None:
    """One event for each kind of input and reason, in enum order."""
    for kind in IgnoredInput:
        for reason in IgnoredInputReason:
            count = ignored.get((kind, reason), 0)
            if count:
                audit.emit(Surface.OPERATIONAL, ignored_body(kind, reason, count))


@dataclass(frozen=True)
class _Decided:
    """A new finding's row and the record that row gives it, not yet emitted."""

    outcome: RowOutcome
    draft: DecisionRecord
    bare: bool = False
    """The finding's own record could not be built; ``draft`` names no location."""


@dataclass(frozen=True)
class _RecordParts:
    """What goes on a finding's record next to its row.

    ``envelopes`` holds every model call of the run in call order: the verify
    stage's, then the stability calls of the corroborate stage. A record of a
    finding of the model's own names a model only when every call used the
    same one, so it must not name one model when a stability run was answered
    by another. A record with a verdict names the first call that gave that
    verdict, which is still a call of the verify stage.
    """

    assigned: PatchAssignment
    envelopes: tuple[VerdictEnvelope, ...]


def _decide(finding: Finding, inputs: GateInputs, parts: _RecordParts) -> _Decided:
    """The finding's row and its record. A record that cannot be built is ``gate.error``."""
    outcome = _outcome(finding, inputs)
    try:
        draft = finding_record(
            finding,
            outcome,
            patch=parts.assigned.patches.get(finding.finding_id),
            proven=finding.finding_id in parts.assigned.proven,
            envelopes=parts.envelopes,
        )
    except Exception as error:
        outcome = error_outcome(error)
        return _Decided(outcome, error_record(finding, outcome), bare=True)
    return _Decided(outcome, draft)


def _approvers(ctx: ReviewContext) -> frozenset[int]:
    """Who may approve or waive in this run.

    Anchor: the ids are ``gate.waiver_approvers`` of ``ctx.manifest``, the
    default branch's manifest. The pull request's own ``security-arch.yaml`` is
    not read here. With no manifest nobody may.
    """
    if ctx.manifest is None:
        return frozenset()
    return frozenset(ctx.manifest.gate.waiver_approvers)


def _second_refusal(
    command: ReviewCommand, finding: Finding, outcome: RowOutcome
) -> IgnoredReason | None:
    """The gate's own look at a command ``resolve_commands`` accepted.

    A secret is refused by its class whatever that function returned, and the
    finding's row must still be one the command's kind resolves.
    """
    if finding.finding_class is FindingClass.SECRET:
        if command.kind is ReviewCommandKind.WAIVE:
            return IgnoredReason.SECRET_NOT_WAIVABLE
        return IgnoredReason.WRONG_RESOLUTION
    would_block = outcome.row is Row.SAST_HIGH_CALLED_FALSE
    if not may_resolve(command.kind, ROWS[outcome.row].resolution, would_block=would_block):
        return IgnoredReason.WRONG_RESOLUTION
    return None


def _waived(
    finding: Finding, entry: _Decided, command: ReviewCommand, parts: _RecordParts
) -> _Decided:
    """The finding's entry once an accepted command resolved it."""
    outcome = waived_outcome(entry.outcome, command)
    try:
        if entry.bare:
            draft = error_record(finding, outcome, waiver=waiver_of(command))
        else:
            draft = finding_record(
                finding,
                outcome,
                patch=parts.assigned.patches.get(finding.finding_id),
                proven=finding.finding_id in parts.assigned.proven,
                envelopes=parts.envelopes,
                waiver=waiver_of(command),
            )
    except Exception as error:
        failed = error_outcome(error)
        return _Decided(failed, error_record(finding, failed), bare=True)
    return _Decided(outcome, draft, bare=entry.bare)


def _apply_commands(
    ctx: ReviewContext,
    findings: Sequence[Finding],
    decided: list[_Decided | None],
    parts: _RecordParts,
) -> tuple[IgnoredCommand, ...]:
    """Replace the entry of every finding an accepted command resolves.

    Returns the commands that changed nothing, in input order, followed by any
    this stage refused itself.
    """
    resolutions = {
        finding.finding_id: ROWS[entry.outcome.row].resolution
        for finding, entry in zip(findings, decided, strict=True)
        if entry is not None
    }
    commands = resolve_commands(
        ctx.commands,
        approvers=_approvers(ctx),
        findings=findings,
        resolutions=resolutions,
        would_block={
            finding.finding_id
            for finding, entry in zip(findings, decided, strict=True)
            if entry is not None and entry.outcome.row is Row.SAST_HIGH_CALLED_FALSE
        },
    )
    ignored = list(commands.ignored)
    applied: set[str] = set()
    for index, finding in enumerate(findings):
        entry = decided[index]
        command = commands.accepted.get(finding.finding_id)
        if entry is None or command is None:
            continue
        applied.add(finding.finding_id)
        refusal = _second_refusal(command, finding, entry.outcome)
        if refusal is None:
            decided[index] = _waived(finding, entry, command, parts)
        else:
            ignored.append(IgnoredCommand(command, refusal, finding_held=True))
    held = {finding.finding_id for finding in findings}
    for finding_id, command in commands.accepted.items():
        if finding_id not in applied:
            ignored.append(
                IgnoredCommand(
                    command, IgnoredReason.WRONG_RESOLUTION, finding_held=finding_id in held
                )
            )
    return tuple(ignored)


def _note_ignored(
    findings: Sequence[Finding], decided: list[_Decided | None], ignored: Sequence[IgnoredCommand]
) -> list[Check]:
    """Put a line for the commands that did not count on the record of the
    finding they name, so that no decision of a person is dropped without a word.

    The lines are ``gating.ignored_command_checks``: a kind, a reason of the
    closed list and a count. Returned are the lines that go on the run's record:
    for the commands that name no finding with a record of its own, and for every
    command of a person who is no approver. Anyone can comment, so those are told
    once for the run and add nothing to a finding. The id a comment typed is not
    repeated.
    """
    holders = Counter(finding.finding_id for finding in findings)
    places = {
        finding.finding_id: index
        for index, finding in enumerate(findings)
        if decided[index] is not None and holders[finding.finding_id] == 1
    }
    by_place: dict[int | None, list[IgnoredCommand]] = {}
    for item in ignored:
        place = places.get(item.command.finding_id)
        if item.reason is IgnoredReason.NOT_AN_APPROVER:
            place = None
        by_place.setdefault(place, []).append(item)
    elsewhere = ignored_command_checks(by_place.pop(None, []))
    for index, items in by_place.items():
        entry = decided[index] if index is not None else None
        if entry is None or index is None:
            continue
        checks = [*entry.draft.checks, *ignored_command_checks(items)]
        draft = entry.draft.model_copy(update={"checks": checks})
        decided[index] = replace(entry, draft=draft)
    return elsewhere


def _emit_ignored_commands(audit: RunAudit, ignored: Sequence[IgnoredCommand]) -> None:
    """An event each for the first ``MAX_IGNORED_COMMAND_EVENTS``, then one counting the rest.

    The limit bounds what comments can add to the run's chain. It bounds no
    decision: every command was judged before this is called.
    """
    for item in ignored[:MAX_IGNORED_COMMAND_EVENTS]:
        audit.emit(Surface.OPERATIONAL, ignored_command_body(item))
    left_out = len(ignored) - MAX_IGNORED_COMMAND_EVENTS
    if left_out > 0:
        audit.emit(Surface.OPERATIONAL, ignored_commands_left_out_body(left_out))


_NOT_OBTAINED_ROWS = frozenset({Row.ANALYSIS_NOT_OBTAINED, Row.ANALYSIS_NOT_OBTAINED_APPROVAL_PATH})


def _cause_of(verified: VerifyResult) -> str | None:
    """Why the verify stage did not send everything, in the fixed words of
    ``gating.not_sent_cause``; ``None`` when it names no such reason.

    A result whose entries cannot be read, such as one a driver stored and
    loaded as something else, names no cause: the gate does not end over a
    sentence.
    """
    try:
        return not_sent_cause(verified.not_sent)
    except Exception:
        return None


def _name_cause(decided: list[_Decided | None], cause: str) -> None:
    """Put ``cause`` on the record of the finding for analysis that was not obtained.

    Only a record still under one of that finding's two rows is touched: one an
    approver's command resolved keeps the sentence of the approval. The row,
    the resolution and every check stay as they are.
    """
    for index, entry in enumerate(decided):
        if entry is not None and not entry.bare and entry.outcome.row in _NOT_OBTAINED_ROWS:
            decided[index] = replace(entry, draft=with_cause(entry.draft, cause))


def _resolved(finding: Finding, outcome: RowOutcome) -> Finding:
    rule = ROWS[outcome.row]
    return finding.model_copy(
        update={"resolution": rule.resolution, "resolution_reason": rule.reason}
    )


def gate(
    ctx: ReviewContext,
    triaged: TriageResult,
    eligibility: Eligibility,
    verified: VerifyResult,
    corroborated: CorroborationResult,
    patches: tuple[PatchVerification, ...],
    *,
    audit: RunAudit | None = None,
    name_not_sent: bool = True,
) -> GateResult:
    """Resolve every new finding by the table and conclude the run.

    The findings are ``triaged.findings``, ``corroborated.net_new`` and, when a
    trigger called for model analysis and the run has none, one
    ``analysis_not_obtained`` finding. Pre-existing ones come back unchanged.
    ``decisions`` holds one record per new finding, in finding order, and then
    the run's.

    With ``audit`` each decision's event goes on the run's chain. Without it the
    records are the same, but their ``audit_event_id`` names no stored event.

    A patch or a proof goes on a record and changes no resolution. A verdict, a
    patch or a proof about a finding the gate does not resolve is left out, and
    one event says how many were.

    A command in ``ctx.commands`` that counts turns its finding advisory and
    goes on that finding's record; one that does not count is one operational
    event, emitted before the first decision event.

    With ``name_not_sent``, the default, the record of the ``analysis_not_obtained`` finding
    says, after its row's sentence, why the verify stage sent nothing or not
    everything: there was nothing it could send, a file was over the size limit
    of one request, or the input needed more requests than a run sends. The
    contract's reason for all three is ``provider_failed``. The words are fixed
    ones of ``gating.not_sent_cause``, chosen by the reasons in
    ``verified.not_sent``, which the verify stage wrote; no path and no id is
    repeated. The row, the resolution and the conclusion do not depend on the
    keyword. With it off the sentence is the row's own, as it is for an
    ineligible run and for every other reason of the run.

    An exception while resolving one finding makes that finding blocking. An
    exception of the audit sink is not caught.
    """
    if audit is None:
        audit = RunAudit(ctx, _UnstoredEvents(), component=COMPONENT)
    findings = triaged.findings + corroborated.net_new_findings
    reason = _not_obtained_reason(eligibility, verified, corroborated)
    if triaged.analysis_called_for and reason is not None:
        findings = (*findings, _analysis_not_obtained(ctx, reason))
    held = HeldFindings.of(findings)
    inputs = GateInputs(
        manifest=ctx.manifest,
        eligible=eligibility.eligible,
        not_obtained_reason=reason,
        suppressed=frozenset(triaged.suppressed_by_path),
        verdicts=_grouped((v.verdict.finding_id, v) for v in corroborated.verdicts)
        if eligibility.eligible
        else {},
        net_new=_grouped((n.finding.finding_id, n) for n in corroborated.net_new),
        approval_path_touched=_approval_path_touched(ctx),
    )
    assigned = assign_patches(
        patches,
        held=held,
        secret_files=frozenset(
            f.file
            for f in findings
            if f.finding_class is FindingClass.SECRET and f.file is not None
        ),
        manifest=ctx.manifest,
    )

    parts = _RecordParts(
        assigned=assigned,
        envelopes=(*verified.envelopes, *corroborated.stability_envelopes),
    )
    decided = [_decide(f, inputs, parts) if _is_new(f) else None for f in findings]
    ignored_commands = _apply_commands(ctx, findings, decided, parts)
    named = name_not_sent and eligibility.eligible
    if named and reason is AnalysisNotObtainedReason.PROVIDER_FAILED:
        cause = _cause_of(verified)
        if cause is not None:
            _name_cause(decided, cause)
    elsewhere = _note_ignored(findings, decided, ignored_commands)

    verdicts_left_out = _ignored_verdicts(corroborated, held, eligible=eligibility.eligible)
    _emit_ignored(audit, {**verdicts_left_out, **assigned.ignored})
    _emit_ignored_commands(audit, ignored_commands)

    decisions: list[DecisionRecord] = []
    resolved: list[Finding] = []
    rows: list[Row] = []
    for finding, entry in zip(findings, decided, strict=True):
        if entry is None:
            resolved.append(finding)
            continue
        decisions.append(emit_decision(audit, entry.draft, {}))
        resolved.append(_resolved(finding, entry.outcome))
        rows.append(entry.outcome.row)

    would_conclude = conclude(tuple(resolved))
    shadow = ctx.gate_mode is GateMode.SHADOW
    published = Conclusion.NEUTRAL if shadow else would_conclude
    decisions.append(
        emit_decision(
            audit,
            run_record_draft(ctx.pr.run_id, would_conclude, rows, elsewhere),
            {
                "would_conclude": would_conclude.value,
                "published_conclusion": published.value,
                "shadow": shadow,
            },
        )
    )
    return GateResult(
        findings=tuple(resolved),
        would_conclude=would_conclude,
        published_conclusion=published,
        decisions=tuple(decisions),
    )
