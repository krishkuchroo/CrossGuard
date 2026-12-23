"""request_proofs: the proof stage's work with its counts (spec 5.1).

A stage function of ``stages.patch`` returns a tuple of contract objects,
which a driver stores as such, so a count cannot ride on it. The function
here returns the tuple together with what it cannot carry: how many findings
were asked about, why a finding has no answer, why a proof was dropped, and
the retries. ``run_review`` can call it in place of the stage function.

Counts are tuples sorted by reason, so equal input gives an equal result.
Every reason is a word of a closed list (``NotAsked``, ``ProofDrop``); no
text of a finding, a file or an answer is in any of them.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

from crossguard_contracts import Eligibility, Finding, Manifest, ProofTest

from ..ports import LLMProvider
from ..types import CorroborationResult, DroppedCount, ReviewContext
from ..verifier.material import CONTEXT_LINES
from ..verifier.options import VerifyOptions
from .call import ask, request_limit
from .material import NotAsked, finding_input, proof_slice
from .options import DEFAULT_PROOF_BUDGET_S, PatchOptions
from .prompts import PROOF_SYSTEM_PROMPT
from .proof_rules import proof_refusal
from .select import proof_candidates
from .validate import parse_proof

ReasonCount = DroppedCount
"""One reason and how often it applied. It is ``types.DroppedCount``, which the
corroborate stage's counts use as well."""

__all__ = ["NotAsked", "ProofRequests", "ReasonCount", "request_proofs"]


def _counted(counts: Counter[str]) -> tuple[ReasonCount, ...]:
    return tuple(ReasonCount(reason, count) for reason, count in sorted(counts.items()))


@dataclass(frozen=True)
class ProofRequests:
    """What ``request_proofs`` did.

    Every candidate is in exactly one place: a proof of ``proofs``, a count
    of ``dropped`` (an answer was parsed and ``proof_refusal`` refused it), or
    a count of ``not_asked`` (there is no parsed answer, for that reason).
    """

    proofs: tuple[ProofTest, ...] = ()
    """The usable proofs, in sorted order of their finding ids."""
    asked: int = 0
    """Findings that were put to a model."""
    not_asked: tuple[ReasonCount, ...] = ()
    """Candidates without a parsed answer, by ``NotAsked`` value."""
    dropped: tuple[ReasonCount, ...] = ()
    """Parsed proofs that were refused, by ``ProofDrop`` value."""
    schema_retries: int = 0
    """Answers that were refused by the reader and asked for again."""
    error_retries: int = 0
    """Waits on a typed provider error."""


def request_proofs(
    ctx: ReviewContext,
    findings: Sequence[Finding],
    corroborated: CorroborationResult,
    eligibility: Eligibility,
    llm: LLMProvider,
    *,
    options: PatchOptions | None = None,
) -> ProofRequests:
    """Ask a model for one proof test for each grounded net-new finding.

    No call is made for a run that is not eligible. Otherwise each finding of
    ``proof_candidates`` gets one call that is shown the finding, its head
    lines and the manifest's fixture names and test paths
    (``material.finding_input``, ``material.proof_slice``). An answer is read
    by ``parse_proof`` and then held to ``proof_refusal``.

    Anchors: the candidates come from findings and checks code wrote; the
    input from the head checkout and the default branch's manifest; of an
    answer only what ``parse_proof`` returned is used.
    """
    if not eligibility.eligible:
        return ProofRequests()
    candidates = proof_candidates(findings, corroborated)
    if not candidates:
        return ProofRequests()
    opts = options if options is not None else PatchOptions()
    verify = opts.verify if opts.verify is not None else VerifyOptions()
    deadline = (
        verify.deadline if verify.deadline is not None else verify.clock() + DEFAULT_PROOF_BUDGET_S
    )
    manifest = ctx.manifest
    limit = request_limit(manifest or Manifest(), llm, verify, PROOF_SYSTEM_PROMPT)
    slice_line = proof_slice(manifest)
    proofs: list[ProofTest] = []
    not_asked: Counter[str] = Counter()
    dropped: Counter[str] = Counter()
    asked = schema_retries = waits = 0
    for finding in candidates:
        parts = finding_input(
            ctx, findings, finding, slice_line=slice_line, context_lines=CONTEXT_LINES
        )
        if isinstance(parts, NotAsked):
            not_asked[parts.value] += 1
            continue
        finding_id = finding.finding_id

        def parser(raw: str, finding_id: str = finding_id) -> ProofTest | None:
            return parse_proof(raw, finding_id)

        answer = ask(
            llm,
            parts,
            purpose="proof",
            system_prompt=PROOF_SYSTEM_PROMPT,
            schema=ProofTest.model_json_schema(),
            parser=parser,
            options=verify,
            deadline=deadline,
            max_bytes=limit,
        )
        schema_retries += answer.schema_retries
        waits += answer.waits
        if answer.reason not in (NotAsked.OVER_SIZE, NotAsked.DELIMITER_COLLISION):
            asked += 1
        if answer.value is None:
            not_asked[(answer.reason or NotAsked.NO_ANSWER).value] += 1
            continue
        refusal = proof_refusal(answer.value, ctx)
        if refusal is None:
            proofs.append(answer.value)
        else:
            dropped[refusal.value] += 1
    return ProofRequests(
        proofs=tuple(proofs),
        asked=asked,
        not_asked=_counted(not_asked),
        dropped=_counted(dropped),
        schema_retries=schema_retries,
        error_retries=waits,
    )
