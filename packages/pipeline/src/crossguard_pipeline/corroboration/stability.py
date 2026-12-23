"""The stability step of the corroborate stage (C3, D-15 to D-19).

A dismissal that passed every other check its severity requires is asked
about twice more: once with the same input and another seed, and once with
the author's prose taken out of the input and a third seed. ``c3`` passes
only when both further answers say what the first said.

The step builds no request of its own. It rebuilds the chunks of the run with
``verifier.call.run_chunks`` and sends them with ``verifier.call.ask_chunk``,
the functions the verify stage calls, so both stages use one system prompt,
one layout, one delimiter rule and one reading of an answer.

Of a further answer this module reads a verdict's ``finding_id``,
``disposition`` and ``reason_code``, and nothing else. It runs no grounding
on a further answer and stores it only as the envelope the request path
wrote. No text of a model goes into a check's detail, a log or an exception.

Agreement of several runs of one model lowers random error and nothing more:
a model that is wrong for a reason every run shares agrees with itself. The
gate therefore never takes ``c3`` in place of ``c1`` or ``c2``.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Final

from crossguard_contracts import (
    Check,
    Disposition,
    Finding,
    ReasonCode,
    Severity,
    Verdict,
    VerdictEnvelope,
)

from ..analysis.pysource import split_lines
from ..gating.table import required_checks
from ..types import ReviewContext
from ..verifier import call
from ..verifier.options import VerifyOptions
from ..verifier.prompt import FileLines, FixedParts, InputParts, input_digest
from .head import HeadFiles
from .prose import blank_prose
from .run import C3, StabilityAsk, StabilityOutcome, VerdictEntry


class StabilityDetail(StrEnum):
    """Why ``c3`` did not pass. A closed list of words this package writes."""

    RUNS_DISAGREE = "runs-disagree"
    """A further run did not say what the first run said."""
    PROSE_NOT_REMOVED = "prose-not-removed"
    """Code could not take the comments and docstrings out of the finding's
    own file, so no run without the author's prose could be made for it."""


DEFAULT_STABILITY_BUDGET_S: Final = 240.0
"""Seconds all waiting of the step may take when the options name no deadline.

The verify stage's default of 600 and this one stay inside the 900 seconds of
a whole review. A driver passes the deadline that is really left.
"""

_SEED_SPAN: Final = 2**31
"""Seeds are kept at or above zero and below this, which every provider that
takes a seed accepts."""

_MAY_BE_OTHER: Final = frozenset({Severity.LOW, Severity.MEDIUM})

_PASSED: Final = Check(name=C3, passed=True)


def _not_passed(detail: StabilityDetail) -> Check:
    return Check(name=C3, passed=False, detail=detail.value)


def further_seeds(seed: int | None) -> tuple[int, int]:
    """The seeds of the two further runs (R-4): the first run's seed plus one
    and plus two, each wrapped into the range a provider accepts. No seed
    counts as zero. The two differ from each other and from ``seed``."""
    base = 0 if seed is None else seed
    return (base + 1) % _SEED_SPAN, (base + 2) % _SEED_SPAN


def _passed(checks: Sequence[Check], name: str) -> bool:
    """Whether a check of that name is present and every one of that name
    passed, which is how the gate counts a check."""
    results = [check.passed for check in checks if check.name == name]
    return bool(results) and all(passed is True for passed in results)


@dataclass(frozen=True)
class _Candidate:
    """One verdict the step is to ask about again."""

    finding_id: str
    index: int
    """The entry's index in the stage's result."""
    envelope_index: int
    finding: Finding
    reason: ReasonCode
    """The reason code of the first verdict."""


def _wanted(ctx: ReviewContext, entry: VerdictEntry) -> _Candidate | None:
    """The candidate for a dismissal that needs only ``c3`` to count, or ``None``.

    Which checks a dismissal needs is the gate's ``required_checks`` for the
    finding's severity and the default branch's manifest. A dismissal is a
    candidate when ``c3`` is among them and every other one is among the
    checks code wrote for it and passed. With the contract's floors that is a
    high or critical dismissal that passed ``c1`` and ``c2``; a manifest that
    asks ``c3`` at medium gets it there as well. The reason ``other`` at high
    or critical is never a candidate: the gate refuses it whatever the checks.
    """
    verdict, finding = entry.verdict, entry.finding
    if finding is None or verdict.disposition is not Disposition.FALSE_POSITIVE:
        return None
    reason = verdict.reason_code
    if reason is None or (reason == ReasonCode.OTHER and finding.severity not in _MAY_BE_OTHER):
        return None
    required = [check.value for check in required_checks(ctx.manifest, finding.severity)]
    if C3 not in required:
        return None
    if not all(_passed(entry.checks, name) for name in required if name != C3):
        return None
    return _Candidate(
        finding_id=finding.finding_id,
        index=entry.index,
        envelope_index=entry.envelope_index,
        finding=finding,
        reason=reason,
    )


def _candidates(ask: StabilityAsk) -> list[_Candidate]:
    """The candidates of a run, in sorted order of finding id."""
    found = [_wanted(ask.ctx, entry) for entry in ask.verdicts]
    return sorted(
        (candidate for candidate in found if candidate is not None),
        key=lambda candidate: (candidate.finding_id, candidate.index),
    )


def _blanked_texts(file: FileLines, head: HeadFiles) -> tuple[str, ...] | None:
    """The lines of ``file``'s ranges with comments and docstrings taken out,
    or ``None`` when code cannot take them out of this file."""
    data = head.data(file.path)
    blanked = None if data is None else blank_prose(file.path, data)
    if blanked is None:
        return None
    try:
        lines = [line.decode("utf-8") for line in split_lines(blanked, python=True)]
    except UnicodeDecodeError:
        return None
    texts: list[str] = []
    for start, end in file.ranges:
        if start < 1 or end > len(lines):
            return None
        texts.extend(lines[start - 1 : end])
    return tuple(texts) if len(texts) == len(file.texts) else None


@dataclass(frozen=True)
class _ProseFree:
    """The input of the second further run for one chunk."""

    parts: InputParts
    blanked: frozenset[str]
    """The files whose comments and docstrings code took out. Every other
    file of the chunk is sent with every line empty."""


def _prose_free(parts: InputParts, head: HeadFiles) -> _ProseFree:
    """``parts`` without the author's prose (D-16, as completed by J-45).

    The pull request body and the commit messages are left out. Each file
    keeps its path and its line ranges, so every line keeps its number: a
    file ``blank_prose`` can read is shown with its comments and docstrings
    blanked; any other file (not Python, refused by ``tokenize`` or ``ast``,
    not plain UTF-8) is shown with every line empty, so none of its text
    reaches the run that exists to leave prose out.
    """
    files: list[FileLines] = []
    blanked: set[str] = set()
    for file in parts.files:
        texts = _blanked_texts(file, head)
        if texts is None:
            texts = ("",) * len(file.texts)
        else:
            blanked.add(file.path)
        files.append(FileLines(path=file.path, ranges=file.ranges, texts=texts))
    fixed = FixedParts(manifest_slice=parts.fixed.manifest_slice)
    return _ProseFree(
        parts=InputParts(fixed=fixed, findings=parts.findings, files=tuple(files)),
        blanked=frozenset(blanked),
    )


def _agrees(candidate: _Candidate, answer: Verdict) -> bool:
    """Whether a further answer dismisses the finding for the first verdict's reason."""
    own = [verdict for verdict in answer.verdicts if verdict.finding_id == candidate.finding_id]
    return bool(own) and all(
        verdict.disposition is Disposition.FALSE_POSITIVE
        and verdict.reason_code == candidate.reason
        for verdict in own
    )


class _Step:
    """One call of the step: the chunks of the run and what has happened so far."""

    def __init__(self, ask: StabilityAsk) -> None:
        self._ask = ask
        chosen = ask.options.verify
        self._options = chosen if chosen is not None else VerifyOptions()
        named = self._options.deadline
        self._deadline = (
            named if named is not None else self._options.clock() + DEFAULT_STABILITY_BUDGET_S
        )
        self._seeds = further_seeds(self._options.seed)
        chunks = call.run_chunks(ask.ctx, ask.triaged, ask.llm, self._options).chunks
        self._parts = [chunk.parts for chunk in chunks]
        self._by_input: dict[tuple[str, tuple[str, ...]], int] = {}
        for index, parts in enumerate(self._parts):
            key = (input_digest(parts), tuple(entry.finding_id for entry in parts.findings))
            self._by_input.setdefault(key, index)
        self._prose_free: dict[int, _ProseFree] = {}
        self._answers: dict[int, tuple[Verdict, Verdict] | None] = {}
        self.envelopes: list[VerdictEnvelope] = []
        self.verdict_checks: dict[int, Check] = {}
        self.not_completed = 0

    def _chunk_of(self, candidate: _Candidate) -> int | None:
        """The rebuilt chunk that has the input of the candidate's first call.

        Anchor: the digest and the finding ids on the envelope were written by
        code when the first request was built, and the chunk is rebuilt by
        code from the head checkout. A run is made only when the two are
        equal, so an envelope of another input gets no stability run.
        """
        envelopes = self._ask.verified.envelopes
        if not 0 <= candidate.envelope_index < len(envelopes):
            return None
        envelope = envelopes[candidate.envelope_index]
        return self._by_input.get((envelope.input_digest, tuple(envelope.given_finding_ids)))

    def _without_prose(self, chunk: int) -> _ProseFree:
        if chunk not in self._prose_free:
            self._prose_free[chunk] = _prose_free(self._parts[chunk], self._ask.head)
        return self._prose_free[chunk]

    def _call(self, parts: InputParts, seed: int) -> Verdict | None:
        """One further run: its verdict, or ``None`` when no strict ``Verdict``
        came back (the retries ended, no provider answered, the deadline).

        The call is handed the smaller of the options' call timeout and the
        time left. Only a run that gave a strict ``Verdict`` leaves an envelope.
        """
        left = self._deadline - self._options.clock()
        if not left > 0:
            return None
        options = replace(self._options, call_timeout_s=min(self._options.call_timeout_s, left))
        answer = call.ask_chunk(
            self._ask.llm, parts, seed=seed, options=options, deadline=self._deadline
        )
        if answer.envelope is None or not answer.strict:
            return None
        self.envelopes.append(answer.envelope)
        return answer.envelope.verdict

    def _run(self, chunk: int) -> tuple[Verdict, Verdict] | None:
        """The two further runs of one chunk, or ``None`` when one of them gave
        no verdict. The second is not made after a first that gave none."""
        same_input, third_seed = self._seeds
        first = self._call(self._parts[chunk], same_input)
        if first is None:
            return None
        second = self._call(self._without_prose(chunk).parts, third_seed)
        if second is None:
            return None
        return first, second

    def take(self, candidate: _Candidate) -> None:
        """Decide one candidate: a check, or a count of why there is none."""
        chunk = self._chunk_of(candidate)
        if chunk is None:
            self.not_completed += 1
            return
        if candidate.finding.file not in self._without_prose(chunk).blanked:
            self.verdict_checks[candidate.index] = _not_passed(StabilityDetail.PROSE_NOT_REMOVED)
            return
        if chunk not in self._answers:
            self._answers[chunk] = self._run(chunk)
        answers = self._answers[chunk]
        if answers is None:
            self.not_completed += 1
            return
        agreed = all(_agrees(candidate, answer) for answer in answers)
        self.verdict_checks[candidate.index] = (
            _PASSED if agreed else _not_passed(StabilityDetail.RUNS_DISAGREE)
        )


def stability_step(ask: StabilityAsk) -> StabilityOutcome:
    """Run the stability check where it can change the gate, and say what was done.

    Candidates (D-15): see ``_wanted``. No candidate, or a run that is known
    to be ineligible: no chunk is built and no call is made.

    The two runs belong to a chunk, not to a verdict: the chunk of a
    candidate is the one whose rebuilt input has the digest and the finding
    ids of the envelope its verdict came in, and two candidates of one chunk
    share its runs. The first further run sends that input again with another
    seed. The second sends it without the author's prose (``_prose_free``)
    and with a third seed. A candidate whose own file could not have its
    prose taken out gets ``c3`` not passed with ``prose-not-removed``, and no
    call is made for a chunk in which every candidate is of that kind.

    Agreement (D-17): each further answer has a verdict for the finding that
    is ``false_positive`` with the first verdict's reason code. Both agree:
    ``c3`` passed. Otherwise ``runs-disagree``. A run that gave no strict
    ``Verdict`` means the check was not completed: no check is written for
    the candidates of that chunk and they are counted. Every further run that
    gave a strict ``Verdict`` is an envelope of the outcome, in call order.

    All waiting ends at the deadline of ``options.verify``, or
    ``DEFAULT_STABILITY_BUDGET_S`` after the start of the step when the
    options name none.

    Anchors: which verdicts are asked about again is decided from checks code
    wrote, the severity the scan wrote and the default branch's manifest; the
    input of each run is rebuilt by code from the head checkout and matched
    to the ``input_digest`` code recorded for the first call; the answers are
    compared by enum values and a finding id that code put into the request.
    The pull request and the model choose none of these. They do choose what
    the runs answer, and agreement of runs of one model lowers random error
    only: the gate never takes ``c3`` in place of ``c1`` or ``c2``.
    """
    eligibility = ask.eligibility
    if eligibility is not None and not eligibility.eligible:
        return StabilityOutcome({}, {})
    candidates = _candidates(ask)
    if not candidates:
        return StabilityOutcome({}, {})
    step = _Step(ask)
    for candidate in candidates:
        step.take(candidate)
    return StabilityOutcome(
        verdict_checks=step.verdict_checks,
        net_new_checks={},
        envelopes=tuple(step.envelopes),
        not_completed=step.not_completed,
    )
