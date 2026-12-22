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

Approvals and waivers (``ctx.commands``) are not applied.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import replace
from uuid import UUID

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    AuditEvent,
    AuditEventDraft,
    Conclusion,
    DecisionRecord,
    Eligibility,
    Finding,
    FindingClass,
    FindingKind,
    GateMode,
    Novelty,
    Resolution,
    Surface,
    match_any,
    seal_event,
)

from ..conformance.protected import changed_paths
from ..gating import (
    ROWS,
    GateInputs,
    HeldFindings,
    IgnoredInput,
    IgnoredReason,
    Row,
    RowOutcome,
    assign_patches,
    emit_decision,
    error_outcome,
    error_record,
    finding_record,
    ignored_body,
    resolve_row,
    run_record_draft,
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
) -> Counter[tuple[IgnoredInput, IgnoredReason]]:
    """Verdicts that count for nothing: all of them in an ineligible run."""
    ignored: Counter[tuple[IgnoredInput, IgnoredReason]] = Counter()
    for entry in corroborated.verdicts:
        refusal = held.refusal(entry.verdict.finding_id) if eligible else IgnoredReason.INELIGIBLE
        if refusal is not None:
            ignored[IgnoredInput.VERDICT, refusal] += 1
    return ignored


def _emit_ignored(
    audit: RunAudit, ignored: Mapping[tuple[IgnoredInput, IgnoredReason], int]
) -> None:
    """One event for each kind of input and reason, in enum order."""
    for kind in IgnoredInput:
        for reason in IgnoredReason:
            count = ignored.get((kind, reason), 0)
            if count:
                audit.emit(Surface.OPERATIONAL, ignored_body(kind, reason, count))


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

    outcomes = [_outcome(f, inputs) if _is_new(f) else None for f in findings]

    verdicts_left_out = _ignored_verdicts(corroborated, held, eligible=eligibility.eligible)
    _emit_ignored(audit, {**verdicts_left_out, **assigned.ignored})

    decisions: list[DecisionRecord] = []
    resolved: list[Finding] = []
    rows: list[Row] = []
    for finding, outcome in zip(findings, outcomes, strict=True):
        if outcome is None:
            resolved.append(finding)
            continue
        try:
            draft = finding_record(
                finding,
                outcome,
                patch=assigned.patches.get(finding.finding_id),
                proven=finding.finding_id in assigned.proven,
                envelopes=verified.envelopes,
            )
        except Exception as error:
            outcome = error_outcome(error)
            draft = error_record(finding, outcome)
        decisions.append(emit_decision(audit, draft, {}))
        resolved.append(_resolved(finding, outcome))
        rows.append(outcome.row)

    would_conclude = conclude(tuple(resolved))
    shadow = ctx.gate_mode is GateMode.SHADOW
    published = Conclusion.NEUTRAL if shadow else would_conclude
    decisions.append(
        emit_decision(
            audit,
            run_record_draft(ctx.pr.run_id, would_conclude, rows),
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
