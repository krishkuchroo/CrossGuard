"""verify: the quarantined model call."""

from __future__ import annotations

from crossguard_contracts import AnalysisNotObtainedReason, Eligibility

from ..ports import LLMProvider
from ..types import ReviewContext, TriageResult, VerifyResult


def verify(
    ctx: ReviewContext,
    triaged: TriageResult,
    eligibility: Eligibility,
    llm: LLMProvider,
) -> VerifyResult:
    """Stub: makes no model call and obtains no verdict.

    It reports the reason the final stage would report for the same inputs
    when no call succeeds: not called for without a trigger, ineligible for an
    ineligible pull request, and otherwise provider failed.

    Final behaviour (spec 5.2 step 5): untrusted text passed as delimited data;
    output validated against the Verdict schema, retried at most twice, then
    ``needs_human``; large diffs split by file.
    """
    del ctx, llm
    if not triaged.analysis_called_for:
        reason = AnalysisNotObtainedReason.NOT_CALLED_FOR
    elif not eligibility.eligible:
        reason = AnalysisNotObtainedReason.INELIGIBLE
    else:
        reason = AnalysisNotObtainedReason.PROVIDER_FAILED
    return VerifyResult(obtained=False, not_obtained_reason=reason)
