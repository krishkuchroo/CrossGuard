"""request_proofs and propose_patches: the work of the two model stages of a
patch, with their counts (spec 5.1).

A stage function of ``stages.patch`` returns a tuple of contract objects,
which a driver stores as such, so a count cannot ride on it. The two
functions here return the tuple together with what it cannot carry: how many
findings were asked about, why a finding has no answer, why a proof was
dropped, and the retries. ``run_review`` can call them in place of the stage
functions.

The limits of one stage call: at most ``MAX_PROOF_CALLS`` or
``MAX_PATCH_CALLS`` findings are put to a model, fewer when the options say
so; all waiting ends at the deadline of the options, or
``DEFAULT_PROOF_BUDGET_S`` or ``DEFAULT_PATCH_BUDGET_S`` after the start when
they name none; and after a provider error no further request is made.

``request_proofs`` takes nothing of a patch and ``propose_patches`` nothing
of a proof: neither has a parameter for it, and the two share no state.

Counts are tuples sorted by reason, so equal input gives an equal result.
Every reason is a word of a closed list (``NotAsked``, ``ProofDrop``,
``AnswerRefusal``); no text of a finding, a file or an answer is in any of them.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Final, Literal

from crossguard_contracts import Eligibility, Finding, Manifest, PatchProposal, ProofTest

from ..ports import LLMProvider
from ..types import CorroborationResult, DroppedCount, ReviewContext
from ..verifier.material import CONTEXT_LINES
from ..verifier.options import VerifyOptions
from ..verifier.prompt import InputParts
from .call import ask, request_limit
from .edits import AnswerRefusal, PatchAnswer
from .material import NotAsked, finding_input, head_file, patch_slice, proof_paths, proof_slice
from .options import (
    DEFAULT_PATCH_BUDGET_S,
    DEFAULT_PROOF_BUDGET_S,
    MAX_PATCH_CALLS,
    MAX_PROOF_CALLS,
    PatchOptions,
)
from .prompts import PATCH_SYSTEM_PROMPT, PROOF_SYSTEM_PROMPT
from .proof_rules import proof_refusal
from .select import patch_candidates, proof_candidates
from .validate import MAX_DIFF_BYTES, parse_patch, parse_proof

PATCH_WINDOW_MARGIN: Final = 3
"""Lines shown to the patch call beyond the manifest's patch window on each
side, so that the lines a patch may touch are seen with what is around them."""

ReasonCount = DroppedCount
"""One reason and how often it applied. It is ``types.DroppedCount``, which the
corroborate stage's counts use as well."""

__all__ = [
    "PATCH_WINDOW_MARGIN",
    "NotAsked",
    "PatchRequests",
    "ProofRequests",
    "ReasonCount",
    "propose_patches",
    "request_proofs",
]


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
    reader: Callable[[str, InputParts], Callable[[str], T | None] | NotAsked]
    """For the id of the asked finding and its input: the reader of a raw
    answer, or why no answer could be read, in which case none is asked for."""
    slice_for: Callable[[Finding], str]
    tell_window: bool
    """Whether the input says which lines may be changed."""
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
    cannot be built, or for which ``call.reader`` has no reader, is counted
    under that refusal and uses up no call of the cap; otherwise one call of
    ``call.ask`` is made. The cap counts findings:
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
            tell_window=call.tell_window,
        )
        if isinstance(parts, NotAsked):
            gathered.not_asked[parts.value] += 1
            continue
        parser = call.reader(finding.finding_id, parts)
        if isinstance(parser, NotAsked):
            gathered.not_asked[parser.value] += 1
            continue
        calls += 1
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
        reader=lambda finding_id, _parts: lambda raw: parse_proof(raw, finding_id),
        slice_for=lambda _finding: slice_line,
        tell_window=False,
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


@dataclass(frozen=True)
class PatchRequests:
    """What ``propose_patches`` did.

    Every candidate is in exactly one place: a proposal of ``proposals`` or a
    count of ``not_asked`` (there is no parsed answer, for that reason).
    """

    proposals: tuple[PatchProposal, ...] = ()
    """One proposal for one finding each, in sorted order of the finding ids.
    None of them has passed an acceptance check."""
    asked: int = 0
    """Findings that were put to a model."""
    not_asked: tuple[ReasonCount, ...] = ()
    """Candidates without a parsed answer, by ``NotAsked`` value."""
    refused_answers: tuple[ReasonCount, ...] = ()
    """Every answer the reader refused, by ``AnswerRefusal`` value: the ones
    that were asked for again and the last ones."""
    schema_retries: int = 0
    """Answers that were refused by the reader and asked for again."""
    error_retries: int = 0
    """Waits on a typed provider error, made through the sleep of the options."""


def propose_patches(
    ctx: ReviewContext,
    findings: Sequence[Finding],
    corroborated: CorroborationResult,
    eligibility: Eligibility,
    llm: LLMProvider,
    *,
    options: PatchOptions | None = None,
) -> PatchRequests:
    """Ask a model for one patch proposal for each finding code confirmed.

    No call is made for a run that is not eligible. Otherwise each finding of
    ``patch_candidates`` gets one call, at most ``MAX_PATCH_CALLS`` in a run,
    that is shown the finding, the head lines around it and a slice of the
    manifest (``material.finding_input``, ``material.patch_slice``). The lines
    reach from ``max(CONTEXT_LINES, patch_window_lines + PATCH_WINDOW_MARGIN)``
    before the finding's first line to as many after its last, with
    ``patch_window_lines`` the manifest's. The call is also told which of them
    a patch may change (``change_window``); a change elsewhere is not refused
    here but by the check of the place. A candidate in a file that holds a
    secret finding, or on a secret path, is counted and never sent. No call
    is given a proof.

    An answer gives line numbers and new lines, and is read by ``parse_patch``
    and by nothing else: a proposal that is handed on names the one asked
    finding and carries a diff code built from the head file. A file from
    which no diff could be built (``material.head_file``) is counted as
    ``unreadable-file`` and not asked about, and one whose lines around the
    finding are too long for any diff as ``lines-too-long``. What the diff does and whether it
    is accepted is not decided here.

    Anchors: the candidates come from findings, enum values and checks code
    wrote; the input from the head checkout and the default branch's
    manifest; of an answer only what ``parse_patch`` returned is used.
    """
    if not eligibility.eligible:
        return PatchRequests()
    candidates = patch_candidates(findings, corroborated)
    if not candidates:
        return PatchRequests()
    opts = options if options is not None else PatchOptions()
    verify = opts.verify if opts.verify is not None else VerifyOptions()
    manifest = ctx.manifest
    window = (manifest or Manifest()).gate.limits.patch_window_lines
    refused: Counter[str] = Counter()

    def reader(
        finding_id: str, parts: InputParts
    ) -> Callable[[str], PatchProposal | None] | NotAsked:
        head = head_file(ctx, parts)
        if head is None:
            return NotAsked.UNREADABLE_FILE
        (asked,) = parts.findings
        if not head.can_change(asked.start, asked.end, MAX_DIFF_BYTES):
            return NotAsked.LINES_TOO_LONG

        def read(raw: str) -> PatchProposal | None:
            answer = parse_patch(raw, finding_id, head)
            if isinstance(answer, AnswerRefusal):
                refused[answer.value] += 1
                return None
            return answer

        return read

    call = _Call[PatchProposal](
        purpose="patch",
        system_prompt=PATCH_SYSTEM_PROMPT,
        schema=PatchAnswer.model_json_schema(),
        reader=reader,
        slice_for=lambda finding: patch_slice(manifest, finding),
        tell_window=True,
        context_lines=max(CONTEXT_LINES, window + PATCH_WINDOW_MARGIN),
        cap=_cap(MAX_PATCH_CALLS, opts.max_patch_calls),
        budget_s=DEFAULT_PATCH_BUDGET_S,
    )
    gathered = _ask_each(ctx, findings, candidates, llm, verify, call)
    return PatchRequests(
        proposals=tuple(gathered.values),
        asked=gathered.asked,
        not_asked=_counted(gathered.not_asked),
        refused_answers=_counted(refused),
        schema_retries=gathered.schema_retries,
        error_retries=gathered.waits,
    )
