"""request_proofs: the proof stage's work with its counts (spec 5.1).

A stage function of ``stages.patch`` returns a tuple of contract objects,
which a driver stores as such, so a count cannot ride on it. The function
here returns the tuple together with what it cannot carry: how many findings
were asked about, why a finding has no answer, why a proof was dropped, and
the retries. ``run_review`` can call it in place of the stage function.

The limits of one stage call: at most ``MAX_PROOF_CALLS`` findings are put
to a model, fewer when the options say so; all waiting ends at the deadline
of the options, or ``DEFAULT_PROOF_BUDGET_S`` after the start when they name
none; and after a provider error no further request is made.

Counts are tuples sorted by reason, so equal input gives an equal result.
Every reason is a word of a closed list (``NotAsked``, ``ProofDrop``); no
text of a finding, a file or an answer is in any of them.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Literal

from crossguard_contracts import Eligibility, Finding, Manifest, ProofTest

from ..ports import LLMProvider
from ..types import CorroborationResult, DroppedCount, ReviewContext
from ..verifier.material import CONTEXT_LINES
from ..verifier.options import VerifyOptions
from .call import ask, request_limit
from .material import NotAsked, finding_input, proof_paths, proof_slice
from .options import DEFAULT_PROOF_BUDGET_S, MAX_PROOF_CALLS, PatchOptions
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


def _cap(own: int, asked_for: int) -> int:
    """The options can only lower a cap: never more than ``own``, never less than none."""
    return min(own, max(0, asked_for))


@dataclass(frozen=True)
class _Call[T]:
    """What is the same for every request of one stage call."""

    purpose: Literal["proof", "patch"]
    system_prompt: str
    schema: dict[str, object]
    parse: Callable[[str, str], T | None]
    """The reader of an answer: the raw text and the id of the asked finding."""
    slice_for: Callable[[Finding], str]
    context_lines: int
    cap: int
    budget_s: float


@dataclass
class _Answers[T]:
    """What one stage call gathered."""

    values: list[T] = field(default_factory=list[T])
    not_asked: Counter[str] = field(default_factory=Counter[str])
    asked: int = 0
    schema_retries: int = 0
    waits: int = 0


def _ask_each[T](
    ctx: ReviewContext,
    findings: Sequence[Finding],
    candidates: Sequence[Finding],
    llm: LLMProvider,
    verify: VerifyOptions,
    call: _Call[T],
) -> _Answers[T]:
    """Put each candidate to a model, in the order given, inside the limits.

    For each candidate, in this order: once ``call.cap`` findings have been
    put to a model it is counted as ``cap``; once the stage has stopped (a
    provider error ended an earlier request, or the clock is at or past the
    deadline) it is counted as ``not-attempted``; a candidate whose input
    cannot be built is counted under that refusal and uses up no call of the
    cap; otherwise one call of ``call.ask`` is made. The cap counts findings:
    an answer that is asked for again is not another finding.

    The deadline is the options' own, or the clock's reading at the start
    plus ``call.budget_s``. It is read before each candidate, and ``ask``
    reads it again before each answer.
    """
    deadline = verify.deadline if verify.deadline is not None else verify.clock() + call.budget_s
    limit = request_limit(ctx.manifest or Manifest(), llm, verify, call.system_prompt)
    gathered = _Answers[T]()
    calls = 0
    stopped = False
    for finding in candidates:
        if calls >= call.cap:
            gathered.not_asked[NotAsked.CAP.value] += 1
            continue
        if not stopped and verify.clock() >= deadline:
            stopped = True
        if stopped:
            gathered.not_asked[NotAsked.NOT_ATTEMPTED.value] += 1
            continue
        parts = finding_input(
            ctx,
            findings,
            finding,
            slice_line=call.slice_for(finding),
            context_lines=call.context_lines,
        )
        if isinstance(parts, NotAsked):
            gathered.not_asked[parts.value] += 1
            continue
        calls += 1

        def parser(raw: str, finding_id: str = finding.finding_id) -> T | None:
            return call.parse(raw, finding_id)

        answer = ask(
            llm,
            parts,
            purpose=call.purpose,
            system_prompt=call.system_prompt,
            schema=call.schema,
            parser=parser,
            options=verify,
            deadline=deadline,
            max_bytes=limit,
        )
        gathered.schema_retries += answer.schema_retries
        gathered.waits += answer.waits
        if answer.reason not in (NotAsked.OVER_SIZE, NotAsked.DELIMITER_COLLISION):
            gathered.asked += 1
        if answer.error_kind is not None:
            stopped = True
        if answer.value is None:
            gathered.not_asked[(answer.reason or NotAsked.NO_ANSWER).value] += 1
        else:
            gathered.values.append(answer.value)
    return gathered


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
    """Waits on a typed provider error, made through the sleep of the options."""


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

    No call is made for a run that is not eligible. Without a manifest, or
    with a manifest that has no ``test`` surface, no proof could be used, so
    no call is made either and each candidate is counted as
    ``no-test-surface``. Otherwise each finding of ``proof_candidates`` gets
    one call, at most ``MAX_PROOF_CALLS`` in a run, that is shown the finding,
    its head lines and the manifest's fixture names and test paths
    (``material.finding_input``, ``material.proof_slice``). An answer is read
    by ``parse_proof`` and then held to ``proof_refusal``; a proof that fails
    a rule is counted and dropped, and its finding is not asked about again.

    Anchors: the candidates come from findings and checks code wrote; the
    input from the head checkout and the default branch's manifest; of an
    answer only what ``parse_proof`` returned is used.
    """
    if not eligibility.eligible:
        return ProofRequests()
    candidates = proof_candidates(findings, corroborated)
    if not candidates:
        return ProofRequests()
    manifest = ctx.manifest
    if not proof_paths(manifest):
        return ProofRequests(
            not_asked=(ReasonCount(NotAsked.NO_TEST_SURFACE.value, len(candidates)),)
        )
    opts = options if options is not None else PatchOptions()
    verify = opts.verify if opts.verify is not None else VerifyOptions()
    slice_line = proof_slice(manifest)
    call = _Call[ProofTest](
        purpose="proof",
        system_prompt=PROOF_SYSTEM_PROMPT,
        schema=ProofTest.model_json_schema(),
        parse=parse_proof,
        slice_for=lambda _finding: slice_line,
        context_lines=CONTEXT_LINES,
        cap=_cap(MAX_PROOF_CALLS, opts.max_proof_calls),
        budget_s=DEFAULT_PROOF_BUDGET_S,
    )
    gathered = _ask_each(ctx, findings, candidates, llm, verify, call)
    proofs: list[ProofTest] = []
    dropped: Counter[str] = Counter()
    for proof in gathered.values:
        refusal = proof_refusal(proof, ctx)
        if refusal is None:
            proofs.append(proof)
        else:
            dropped[refusal.value] += 1
    return ProofRequests(
        proofs=tuple(proofs),
        asked=gathered.asked,
        not_asked=_counted(gathered.not_asked),
        dropped=_counted(dropped),
        schema_retries=gathered.schema_retries,
        error_retries=gathered.waits,
    )
