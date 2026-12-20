"""gate: resolutions and the conclusion. Code decides; the model never does."""

from __future__ import annotations

from crossguard_contracts import Conclusion, Finding, GateMode, Resolution, ResolutionReason

from ..types import CorroborationResult, GateResult, PatchVerification, ReviewContext, VerifyResult


def conclude(findings: tuple[Finding, ...]) -> Conclusion:
    """The worst resolution present decides (spec 5.2 step 8)."""
    resolutions = {f.resolution for f in findings}
    if Resolution.BLOCKING in resolutions or None in resolutions:
        return Conclusion.FAILURE
    if Resolution.NEEDS_PERSON in resolutions:
        return Conclusion.ACTION_REQUIRED
    if Resolution.ADVISORY in resolutions:
        return Conclusion.NEUTRAL
    return Conclusion.SUCCESS


def gate(
    ctx: ReviewContext,
    findings: tuple[Finding, ...],
    verified: VerifyResult,
    corroborated: CorroborationResult,
    patches: tuple[PatchVerification, ...],
) -> GateResult:
    """Stub: applies no table row. Every finding it is handed becomes blocking.

    That is the fail-closed placeholder for the table of spec 5.2 step 8: until
    the table exists, nothing is dismissed, suppressed, waived or approved, and
    no decision record is written.
    """
    del verified, corroborated, patches
    resolved = tuple(
        f.model_copy(
            update={"resolution": Resolution.BLOCKING, "resolution_reason": ResolutionReason.OPEN}
        )
        for f in findings
    )
    would_conclude = conclude(resolved)
    published = Conclusion.NEUTRAL if ctx.gate_mode is GateMode.SHADOW else would_conclude
    return GateResult(
        findings=resolved,
        would_conclude=would_conclude,
        published_conclusion=published,
    )
