"""request_proof, propose_patch and verify_patch.

``findings`` is every finding of the run in full, scanner and net-new alike,
so each stage can read the location, kind and rule of what it acts on.

``request_proof`` and ``propose_patch`` do their work through
``patch_requests``. The first makes a model call for each grounded net-new
finding and hands on only proofs that code could keep; the second makes one
for each finding code confirmed and hands on proposals that no acceptance
check has yet looked at. ``request_proof`` runs first and neither is given
what the other returned.

``verify_patch`` does its work through ``patch_acceptance``: every acceptance
check by code on a tree this lane patched itself, and then one run of the
patch sandbox for each proposal that passed them all.
"""

from __future__ import annotations

from crossguard_contracts import Eligibility, Finding, PatchProposal, ProofTest

from ..patch_acceptance.verification import verify_proposals
from ..patch_requests.options import PatchOptions
from ..patch_requests.run import propose_patches, request_proofs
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
    *,
    options: PatchOptions | None = None,
) -> tuple[PatchProposal, ...]:
    """Ask a model for a patch proposal for each finding code confirmed (spec 5.1).

    For which findings a call is made: each new finding that is not a secret
    finding and is a scanner SAST finding whose every verdict is
    ``true_positive`` with ``c1`` passed, a route-auth violation of the
    manifest checks, or a net-new finding whose ``c1`` passed; in sorted order
    of finding id, one call each, at most ``MAX_PATCH_CALLS`` in a run. Never
    for a finding with a ``false_positive`` or ``needs_human`` verdict, a
    finding suppressed by path, a pre-existing finding, or a dependency,
    coverage or other policy finding. A finding in a file that holds a secret
    finding, or on a secret path, is not sent. No call is made for a run that
    is not eligible; the stage then returns an empty tuple.

    What a call is given: the one finding as code wrote it, the head lines
    around it, the manifest slice of the verify stage and, for a route
    finding, the name its rule requires. It is never given a proof: the stage
    has no parameter for one.

    What is kept of an answer: line numbers and new lines for exactly the
    asked finding, asked for at most three times. Code builds the diff of the
    returned ``PatchProposal`` from them and from the head file, and writes
    the id. A returned proposal has passed no
    acceptance check; ``verify_patch`` decides about it.
    ``patch_requests.propose_patches`` returns the same proposals with the
    counts of what was left out.

    ``options`` is keyword-only; ``None`` is the defaults of ``PatchOptions``,
    with which the stage gives itself ``DEFAULT_PATCH_BUDGET_S`` for all its
    waiting.

    Anchors: the candidates come from kinds, enum values and checks code
    wrote; the input from the head checkout and the default branch's
    manifest, which the pull request cannot write; an answer is read through
    ``parse_patch`` only.
    """
    return propose_patches(ctx, findings, corroborated, eligibility, llm, options=options).proposals


def verify_patch(
    ctx: ReviewContext,
    findings: tuple[Finding, ...],
    proposals: tuple[PatchProposal, ...],
    proofs: tuple[ProofTest, ...],
    eligibility: Eligibility,
    sandbox: PatchSandboxPort,
    *,
    options: PatchOptions | None = None,
) -> tuple[PatchVerification, ...]:
    """Decide which proposals are accepted (spec 5.2 step 7; settles C4).

    One ``PatchVerification`` for each proposal, in input order. For a run
    that is not eligible the stage returns an empty tuple and calls nothing.

    What it does for a proposal, in this order and stopping at the first
    check that is not passed: the target (exactly one new finding of the run
    that may be patched), the shape of the diff, ``git apply`` in a private
    workspace, where the patch changed the file, what the changed file now
    holds, the rules of the manifest on the patched tree, the scanners on it,
    the re-check of the original finding by its kind, and whether everything
    else the patch changed is on a short list. Each is a ``Check`` on the result, by name, with a
    closed word as detail. ``patch_acceptance.verify_proposals`` has the
    order and the reasons in full.

    When the sandbox is called: only for a proposal that passed every check
    before it, once, with the proposal and its target finding, after the
    private workspace was removed, and at most ``MAX_SANDBOX_RUNS`` times in
    a run. A call of the port that raises is one of those runs and refuses
    that proposal (``sandbox-error``); the stage goes on with the next one
    and does not raise.

    What the three flags mean. ``accepted``: every one of the ten checks
    was made and passed, the last being the sandbox saying that it applied
    the patch and that the default branch's tests passed. That answer is
    necessary and never sufficient. ``unverified_suggestion``: every check up
    to the re-check passed, and no check could confirm the patch against its
    finding, or it changes something that is not on the short list; such a
    proposal is never accepted, is not sent to the sandbox, and the gate shows
    it to people only. ``proof_holds``: ``None`` when no
    proof was sent to the sandbox; a refused proposal has neither flag.

    ``options`` is keyword-only; ``None`` is the defaults of ``PatchOptions``.
    ``options.scan`` is the scan configuration of the re-scan and
    ``options.max_sandbox_runs`` can lower the cap.

    The checks run in the process that calls this function. It starts
    ``git`` and, through the scan configuration, Gitleaks, Semgrep and
    Bandit: where one of them is missing every proposal is refused
    (``git-not-available``, ``tool-error``) and nothing is accepted or
    suggested.

    Anchors: the findings are the run's own; every check anchors on the
    default branch's manifest, the head checkout and a workspace only this
    process writes, as ``patch_acceptance`` says for each; the sandbox's two
    booleans are trusted for what the sandbox observed and for nothing else.
    """
    return verify_proposals(ctx, findings, proposals, proofs, eligibility, sandbox, options=options)
