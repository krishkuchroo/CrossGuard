"""gate: resolutions and the conclusion. Code decides; the model never does."""

from __future__ import annotations

from crossguard_contracts import (
    Conclusion,
    Eligibility,
    Finding,
    GateMode,
    Resolution,
    ResolutionReason,
)

from ..types import (
    CorroborationResult,
    GateResult,
    PatchVerification,
    ReviewContext,
    TriageResult,
    VerifyResult,
)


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
    triaged: TriageResult,
    eligibility: Eligibility,
    verified: VerifyResult,
    corroborated: CorroborationResult,
    patches: tuple[PatchVerification, ...],
) -> GateResult:
    """Stub: applies no table row. Every finding it is handed becomes blocking.

    The findings it resolves are ``triaged.findings`` plus
    ``corroborated.net_new``. The table of spec 5.2 step 8 reads the rest of its
    inputs from: ``triaged`` (path suppression, triggers fired), ``eligibility``
    and ``verified`` (was analysis obtained, and if not, why), ``corroborated``
    (checks per verdict and per net-new finding), ``patches``, and from ``ctx``
    the manifest, ``changed_files`` and ``commands`` (approvals and waivers).

    This stub is the fail-closed placeholder: nothing is dismissed, suppressed,
    waived or approved, and no decision record is written.
    """
    del eligibility, verified, patches
    findings = triaged.findings + corroborated.net_new_findings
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
