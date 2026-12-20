"""propose_patch, request_proof and verify_patch."""

from __future__ import annotations

from crossguard_contracts import PatchProposal, ProofTest

from ..ports import LLMProvider, PatchSandboxPort
from ..types import CorroborationResult, Eligibility, PatchVerification, ReviewContext


def propose_patch(
    ctx: ReviewContext,
    corroborated: CorroborationResult,
    eligibility: Eligibility,
    llm: LLMProvider,
) -> tuple[PatchProposal, ...]:
    """Stub: proposes nothing. Final behaviour: one call per confirmed true positive."""
    del ctx, corroborated, eligibility, llm
    return ()


def request_proof(
    ctx: ReviewContext,
    corroborated: CorroborationResult,
    eligibility: Eligibility,
    llm: LLMProvider,
) -> tuple[ProofTest, ...]:
    """Stub: requests nothing. Final behaviour: asked before and without sight of any patch."""
    del ctx, corroborated, eligibility, llm
    return ()


def verify_patch(
    ctx: ReviewContext,
    proposals: tuple[PatchProposal, ...],
    proofs: tuple[ProofTest, ...],
    eligibility: Eligibility,
    sandbox: PatchSandboxPort,
) -> tuple[PatchVerification, ...]:
    """Stub: accepts nothing and never calls the sandbox.

    Final behaviour (spec 5.2 step 7, settles C4): acceptance checks by code,
    then the default branch's tests in a container with no network.
    """
    del ctx, proofs, eligibility, sandbox
    return tuple(PatchVerification(proposal=p, accepted=False) for p in proposals)
