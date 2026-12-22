"""gate: resolutions and the conclusion. Code decides; the model never does.

The gate works in two passes. The first gives every new finding a row of the
table (``gating.table``). The second builds each finding's decision record,
emits its audit event and writes the row's resolution on the finding. The run's
own record comes last.
"""

from __future__ import annotations

import hashlib
import json
from uuid import UUID

from crossguard_contracts import (
    AuditEvent,
    AuditEventDraft,
    Conclusion,
    DecisionRecord,
    Eligibility,
    Finding,
    GateMode,
    Novelty,
    Resolution,
    seal_event,
)

from ..gating import (
    ROWS,
    GateInputs,
    RowOutcome,
    emit_decision,
    error_outcome,
    error_record,
    finding_record,
    resolve_row,
    run_record_draft,
)
from ..run_audit import RunAudit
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


def _outcome(finding: Finding, inputs: GateInputs) -> RowOutcome:
    try:
        return resolve_row(finding, inputs)
    except Exception as error:
        return error_outcome(error)


def _draft(finding: Finding, outcome: RowOutcome) -> tuple[DecisionRecord, RowOutcome]:
    """The finding's record and the row it names: ``gate.error`` when it cannot be built."""
    try:
        return finding_record(finding, outcome), outcome
    except Exception as error:
        failed = error_outcome(error)
        return error_record(finding, failed), failed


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

    The findings are ``triaged.findings`` and ``corroborated.net_new``.
    Pre-existing ones come back unchanged. ``decisions`` holds one record per new
    finding, in finding order, and then the run's.

    With ``audit`` each decision's event goes on the run's chain. Without it the
    records are the same, but their ``audit_event_id`` names no stored event.

    An exception while resolving one finding makes that finding blocking. An
    exception of the audit sink is not caught.
    """
    del patches
    if audit is None:
        audit = RunAudit(ctx, _UnstoredEvents(), component=COMPONENT)
    findings = triaged.findings + corroborated.net_new_findings
    inputs = GateInputs(
        manifest=ctx.manifest,
        eligible=eligibility.eligible,
        not_obtained_reason=verified.not_obtained_reason,
        suppressed=frozenset(triaged.suppressed_by_path),
        verdicts={},
        net_new={},
        approval_path_touched=False,
    )

    outcomes = [_outcome(f, inputs) if _is_new(f) else None for f in findings]

    decisions: list[DecisionRecord] = []
    resolved: list[Finding] = []
    for finding, outcome in zip(findings, outcomes, strict=True):
        if outcome is None:
            resolved.append(finding)
            continue
        draft, final = _draft(finding, outcome)
        decisions.append(emit_decision(audit, draft, {}))
        resolved.append(_resolved(finding, final))

    would_conclude = conclude(tuple(resolved))
    shadow = ctx.gate_mode is GateMode.SHADOW
    published = Conclusion.NEUTRAL if shadow else would_conclude
    decisions.append(
        emit_decision(
            audit,
            run_record_draft(ctx.pr.run_id, would_conclude),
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
