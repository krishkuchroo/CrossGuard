"""request_proof, propose_patch and verify_patch.

``findings`` is every finding of the run in full, scanner and net-new alike,
so each stage can read the location, kind and rule of what it acts on.

``request_proof`` does its work through ``patch_requests``: it makes a model
call for each grounded net-new finding and hands on only proofs that code
could keep. ``propose_patch`` and ``verify_patch`` are still stubs.
"""

from __future__ import annotations

from crossguard_contracts import Eligibility, Finding, PatchProposal, ProofTest

from ..patch_requests.options import PatchOptions
from ..patch_requests.run import request_proofs
from ..ports import LLMProvider, PatchSandboxPort
from ..types import CorroborationResult, PatchVerification, ReviewContext


def request_proof(
    ctx: ReviewContext,
    findings: tuple[Finding, ...],
    corroborated: CorroborationResult,
    eligibility: Eligibility,
    llm: LLMProvider,
    *,
    options: PatchOptions | None = None,
) -> tuple[ProofTest, ...]:
    """Ask a model for a proof test for each grounded net-new finding (spec 5.1).

    Who is asked about: each new finding of kind ``llm_net_new`` whose ``c1``
    check passed, in sorted order of finding id, one call each. No call is
    made for a run that is not eligible; the stage then returns an empty
    tuple.

    What a call is given: the one finding as code wrote it, the head lines
    around it, and the fixture names and test paths of the manifest. The
    stage runs before ``propose_patch`` and has no parameter through which a
    proposal could reach it, so a proof is written without sight of any patch.

    What is kept of an answer: a strict ``ProofTest`` for the asked finding,
    with the finding id written by code, asked for at most three times, and
    only when the rules of ``patch_requests.proof_refusal`` hold. A proof that
    fails a rule is dropped, never repaired. ``patch_requests.request_proofs``
    returns the same proofs with the counts of what was left out.

    ``options`` is keyword-only; ``None`` is the defaults of ``PatchOptions``,
    with which the stage gives itself ``DEFAULT_PROOF_BUDGET_S`` for all its
    waiting.

    Anchors: the candidates come from findings and checks code wrote; the
    input from the head checkout and the default branch's manifest, which the
    pull request cannot write; an answer is read through ``parse_proof`` and
    ``proof_refusal`` only.
    """
    return request_proofs(ctx, findings, corroborated, eligibility, llm, options=options).proofs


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
