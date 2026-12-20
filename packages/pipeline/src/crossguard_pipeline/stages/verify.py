"""verify: the quarantined model call."""

from __future__ import annotations

from ..ports import LLMProvider
from ..types import Eligibility, ReviewContext, TriageResult, VerifyResult


def verify(
    ctx: ReviewContext,
    triaged: TriageResult,
    eligibility: Eligibility,
    llm: LLMProvider,
) -> VerifyResult:
    """Stub: makes no model call and obtains no verdict.

    Final behaviour (spec 5.2 step 5): untrusted text passed as delimited data;
    output validated against the Verdict schema, retried at most twice, then
    ``needs_human``; large diffs split by file.
    """
    del ctx, triaged, eligibility, llm
    return VerifyResult(obtained=False, not_obtained_reason="stub: verifier not built")
