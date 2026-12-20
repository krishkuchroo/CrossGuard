"""triage: path suppression and escalation triggers."""

from __future__ import annotations

from crossguard_contracts import Finding

from ..types import ReviewContext, TriageResult


def triage(ctx: ReviewContext, findings: tuple[Finding, ...]) -> TriageResult:
    """Stub: passes findings through, suppresses nothing, fires no trigger.

    Final behaviour (spec 5.2 step 4): a SAST finding is suppressed by path only
    when its file is non-production and no production module imports it.
    """
    del ctx
    return TriageResult(findings=findings)
