"""request_proof, propose_patch and verify_patch.

``findings`` is every finding of the run in full, scanner and net-new alike,
so each stage can read the location, kind and rule of what it acts on.
"""

from __future__ import annotations

from crossguard_contracts import Eligibility, Finding, PatchProposal, ProofTest

from ..ports import LLMProvider, PatchSandboxPort
from ..types import CorroborationResult, PatchVerification, ReviewContext


def request_proof(
    ctx: ReviewContext,
    findings: tuple[Finding, ...],
    corroborated: CorroborationResult,
    eligibility: Eligibility,
    llm: LLMProvider,
) -> tuple[ProofTest, ...]:
    """Stub: requests nothing.

    Final behaviour: one call per net-new finding, made before ``propose_patch``
    and without sight of any patch, which is why it takes no proposals.
    """
    del ctx, findings, corroborated, eligibility, llm
    return ()


def propose_patch(
    ctx: ReviewContext,
    findings: tuple[Finding, ...],
    corroborated: CorroborationResult,
    eligibility: Eligibility,
    llm: LLMProvider,
) -> tuple[PatchProposal, ...]:
    """Stub: proposes nothing. Final behaviour: one call per confirmed true positive."""
    del ctx, findings, corroborated, eligibility, llm
    return ()


def verify_patch(
    ctx: ReviewContext,
    findings: tuple[Finding, ...],
    proposals: tuple[PatchProposal, ...],
    proofs: tuple[ProofTest, ...],
    eligibility: Eligibility,
    sandbox: PatchSandboxPort,
) -> tuple[PatchVerification, ...]:
    """Stub: accepts nothing and never calls the sandbox.

    Final behaviour (spec 5.2 step 7, settles C4): acceptance checks by code
    against each target finding, then the default branch's tests in a container
    with no network.
    """
    del ctx, findings, proofs, eligibility, sandbox
    return tuple(PatchVerification(proposal=p, accepted=False) for p in proposals)
