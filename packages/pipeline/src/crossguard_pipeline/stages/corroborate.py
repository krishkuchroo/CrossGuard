"""corroborate: grounding (C1), reason check (C2), stability (C3)."""

from __future__ import annotations

from ..ports import LLMProvider
from ..types import CorroborationResult, ReviewContext, TriageResult, VerifyResult


def corroborate(
    ctx: ReviewContext,
    triaged: TriageResult,
    verified: VerifyResult,
    llm: LLMProvider,
) -> CorroborationResult:
    """Stub: corroborates nothing, so no verdict can change an outcome.

    Final behaviour (spec 5.2 step 6): a verdict changes the outcome only as far
    as code can back it up, and each check is recorded. A net-new finding comes
    back as a ``CorroboratedNetNew``: the finding with its id and severity
    assigned by code, its checks, and the manifest rule it cites.
    """
    del ctx, triaged, verified, llm
    return CorroborationResult()
