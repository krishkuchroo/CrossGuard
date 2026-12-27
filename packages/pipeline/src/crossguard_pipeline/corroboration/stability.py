"""The stability step of the corroborate stage (C3, D-15 to D-19).

A verdict that would change the gate once ``c3`` passed is asked about twice
more: once with the same input and another seed, and once with the author's
prose taken out of the input and a third seed. ``c3`` passes only when both
further answers say what the first said. Such a verdict is a dismissal that
passed every other check its severity requires; a dismissal of a high finding
that only ``c2`` did not confirm, which ``c3`` takes from blocked to a person
(``gating.table.called_false``); or a finding of the model's own that is
grounded and cites a rule of the default branch's manifest with ``enforce: block``.

The evaluation has two options that ask about more dismissals, so that it can
measure them: ``stability_when_c2_failed`` and
``stability_for_every_dismissal`` (``_candidates``). A ``c3`` written for
either is for a dismissal whose row does not depend on it.

The step builds no request of its own. It rebuilds the chunks of the run with
``verifier.call.run_chunks`` and sends them with ``verifier.call.ask_chunk``,
the functions the verify stage calls, so both stages use one system prompt,
one layout, one delimiter rule and one reading of an answer.

Of a further answer this module reads a verdict's ``finding_id``,
``disposition`` and ``reason_code``, and of a finding of the model's own its
``cwe``, ``cited_file`` and ``cited_lines``, and nothing else. It runs no
grounding on a further answer and stores it only as the envelope the request
path wrote. No text of a model goes into a check's detail, a log or an
exception.

Agreement of several runs of one model lowers random error and nothing more:
a model that is wrong for a reason every run shares agrees with itself. The
gate therefore never dismisses on ``c3`` in place of ``c1`` or ``c2``. With ``c1``
and ``c3`` alone a high finding is left to a person.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Final

from crossguard_contracts import (
    Check,
    CweCategory,
    Disposition,
    Finding,
    LineRange,
    ReasonCode,
    Severity,
    Verdict,
    VerdictEnvelope,
)

from ..analysis.pysource import split_lines
from ..gating.table import called_false, required_checks
from ..ports import LLMErrorKind
from ..reasons import cwe_category
from ..types import ReviewContext
from ..verifier import call
from ..verifier.options import VerifyOptions
from ..verifier.prompt import FileLines, FixedParts, InputParts, input_digest
from .grounding import C1, cwe_number, lines_overlap
from .head import HeadFiles
from .netnew import blocking_rules
from .options import MAX_STABILITY_CALLS
from .prose import blank_prose
from .run import C2, C3, NetNewEntry, StabilityAsk, StabilityOutcome, VerdictEntry


class StabilityDetail(StrEnum):
    """Why ``c3`` did not pass. A closed list of words this package writes."""

    RUNS_DISAGREE = "runs-disagree"
    """A further run did not say what the first run said."""
    PROSE_NOT_REMOVED = "prose-not-removed"
    """Code could not take the comments and docstrings out of the finding's
    own file, so no run without the author's prose could be made for it."""


class NoStability(StrEnum):
    """Why a verdict that was to be asked about again got no ``c3``. A closed
    list of words this package writes; the gate puts one on the record."""

    CAP = "left-out-by-the-cap"
    """The calls of the run were used up."""
    DEADLINE = "the-time-ran-out"
    USAGE_LIMIT = "the-usage-limit"
    """The provider's limit was reached and did not end in the time left."""
    NO_ANSWER = "no-valid-answer"
    """No provider answered, or no answer was a valid verdict."""
    INPUT = "the-input-changed"
    """The input of the first call could not be built again."""


_WAITED: Final[Mapping[LLMErrorKind | None, NoStability]] = {
    LLMErrorKind.USAGE_LIMIT: NoStability.USAGE_LIMIT,
    LLMErrorKind.RATE_LIMIT: NoStability.DEADLINE,
    LLMErrorKind.TIMEOUT: NoStability.DEADLINE,
}


DEFAULT_STABILITY_BUDGET_S: Final = 240.0
"""Seconds all waiting of the step may take when the options name no deadline.

The verify stage's default of 600 and this one stay inside the 900 seconds of
a whole review. A driver passes the deadline that is really left.
"""

_SEED_SPAN: Final = 2**31
"""Seeds are kept at or above zero and below this, which every provider that
takes a seed accepts."""

CALLS_PER_CHUNK: Final = 2
"""The further runs of one chunk, each one call of the request path."""

_PASSED: Final = Check(name=C3, passed=True)


def _not_passed(detail: StabilityDetail) -> Check:
    return Check(name=C3, passed=False, detail=detail.value)


def further_seeds(seed: int | None) -> tuple[int, int]:
    """The seeds of the two further runs (R-4): the first run's seed plus one
    and plus two, each wrapped into the range a provider accepts. No seed
    counts as zero. The two differ from each other and from ``seed``."""
    base = 0 if seed is None else seed
    return (base + 1) % _SEED_SPAN, (base + 2) % _SEED_SPAN


def _failed(checks: Sequence[Check], name: str) -> bool:
    """Whether a check of that name was run and did not count as passed."""
    return any(check.name == name for check in checks) and not _passed(checks, name)


def _passed(checks: Sequence[Check], name: str) -> bool:
    """Whether a check of that name is present and every one of that name
    passed, which is how the gate counts a check."""
    results = [check.passed for check in checks if check.name == name]
    return bool(results) and all(passed is True for passed in results)


@dataclass(frozen=True)
class _Candidate:
    """One verdict, or one finding of the model's own, to ask about again."""

    finding_id: str
    index: int
    """The entry's index in the stage's result, among its own kind."""
    envelope_index: int
    finding: Finding
    """The scanner finding of a dismissal, or the finding code wrote from a claim."""
    reason: ReasonCode | None
    """The reason code of the first verdict; ``None`` for a finding of the model's own."""
    places: tuple[LineRange, ...] = ()
    """For a finding of the model's own, the lines of every claim it was made from."""
    for_a_person: bool = False
    """``c3`` can only take it from blocked to a person, not dismiss it."""


def _wanted(ctx: ReviewContext, entry: VerdictEntry, *, when_c2_failed: bool) -> _Candidate | None:
    """The candidate for a dismissal that needs only ``c3`` to count, or ``None``.

    Which checks a dismissal needs is the gate's ``required_checks`` for the
    finding's severity and the default branch's manifest. A dismissal is a
    candidate when ``c3`` is among them and every other one is among the
    checks code wrote for it and passed. With the contract's floors that is a
    high or critical dismissal that passed ``c1`` and ``c2``; a manifest that
    asks ``c3`` at medium gets it there as well. The reason ``other`` is never
    a candidate: the gate refuses it whatever the checks.

    ``when_c2_failed`` is the evaluation's switch (R-2): with it, a dismissal
    whose ``c2`` was run and did not pass is a candidate too, when every
    required check but ``c2`` and ``c3`` passed. The gate still needs ``c2``,
    so such a run changes no resolution; it only lets grounding with
    stability alone be measured.
    """
    verdict, finding = entry.verdict, entry.finding
    if finding is None or verdict.disposition is not Disposition.FALSE_POSITIVE:
        return None
    reason = verdict.reason_code
    if reason is None or reason == ReasonCode.OTHER:
        return None
    required = [check.value for check in required_checks(ctx.manifest, finding.severity)]
    if C3 not in required:
        return None
    others = [name for name in required if name != C3]
    if not all(_passed(entry.checks, name) for name in others):
        measured = when_c2_failed and C2 in others and _failed(entry.checks, C2)
        if not measured:
            return None
        if not all(_passed(entry.checks, name) for name in others if name != C2):
            return None
    return _Candidate(
        finding_id=finding.finding_id,
        index=entry.index,
        envelope_index=entry.envelope_index,
        finding=finding,
        reason=reason,
    )


def _wanted_for_a_person(ctx: ReviewContext, entry: VerdictEntry) -> _Candidate | None:
    """The candidate for a dismissal that a passed ``c3`` would take from
    blocked to a person, or ``None``. What that needs is the table's
    ``called_false``, asked with a ``c3`` that passed in place of none.

    Anchor: as for ``_wanted``. A dismissal that ``c3`` could still dismiss is
    ``_wanted`` and is looked at first.
    """
    verdict, finding = entry.verdict, entry.finding
    if finding is None:
        return None
    required = required_checks(ctx.manifest, finding.severity)
    if not called_false(finding.severity, verdict, (*entry.checks, _PASSED), required):
        return None
    return _Candidate(
        finding_id=finding.finding_id,
        index=entry.index,
        envelope_index=entry.envelope_index,
        finding=finding,
        reason=verdict.reason_code,
        for_a_person=True,
    )


def _wanted_net_new(blocking: frozenset[str], entry: NetNewEntry) -> _Candidate | None:
    """The candidate for a grounded finding of the model's own that cites a
    rule which blocks, or ``None``.

    Anchor: the rule id is the one ``netnew`` wrote on the entry, which it
    sets only when it equals the id of a rule of the default branch's
    manifest; it is looked up here in that manifest's rules again. An id of
    ``routes.rules``, a rule that only advises and a run without a manifest
    give no candidate, because the gate could not block on such a finding.
    """
    rule = entry.manifest_rule
    if rule is None or rule not in blocking:
        return None
    if not _passed(entry.checks, C1):
        return None
    return _Candidate(
        finding_id=entry.finding.finding_id,
        index=entry.index,
        envelope_index=entry.envelope_index,
        finding=entry.finding,
        reason=None,
        places=entry.places,
    )


def _measured(entry: VerdictEntry) -> _Candidate | None:
    """The candidate for a grounded dismissal, or ``None``: a ``false_positive``
    verdict with a reason code, for a scanner finding the run holds, whose
    ``c1`` was written and passed.

    It is asked about for the evaluation's option
    ``stability_for_every_dismissal`` alone, so it reads neither the severity
    nor ``c2`` nor which reason code it is: the reason ``other`` at high or
    critical, which the gate refuses whatever the checks, is a candidate here.
    A verdict without a reason code is none; the contract refuses such a
    dismissal, and a further answer could not be compared with it.

    Anchor: the ``c1`` check is the one code wrote for this entry, the
    finding is the one triage holds, and of the verdict only the
    ``disposition`` and ``reason_code`` enums are read.
    """
    verdict, finding = entry.verdict, entry.finding
    if finding is None or verdict.disposition is not Disposition.FALSE_POSITIVE:
        return None
    reason = verdict.reason_code
    if reason is None or not _passed(entry.checks, C1):
        return None
    return _Candidate(
        finding_id=finding.finding_id,
        index=entry.index,
        envelope_index=entry.envelope_index,
        finding=finding,
        reason=reason,
    )


_RANK: Final = {Severity.CRITICAL: 1, Severity.HIGH: 2}


def _in_order(found: Iterable[_Candidate | None], key: str) -> list[_Candidate]:
    """The candidates among ``found``, in the order they are asked about.

    First the findings of the model's own, which could block, then the
    dismissals by severity, critical and high before the high ones that can only
    go to a person, and those before the rest, which blocks nothing. So the calls
    for a person take none of the cap from a finding that blocks. They can take
    one from a dismissal of a medium finding when the manifest asks for ``c3``
    there: it then stays a warning. Within one rank by a hash of the run's key and
    the finding id (``CorroborationOptions.order_source``).

    Anchor: the rank is read from what code wrote and the severity of the
    scan. A finding id is a hash over content the author of the pull request
    writes, so an order by the id alone could be steered: enough findings with
    low ids would use up the cap. The key is not known to the author.
    """

    def place(candidate: _Candidate) -> tuple[int, str, int]:
        rank = 0 if candidate.reason is None else _RANK.get(candidate.finding.severity, 4)
        if candidate.for_a_person:
            rank = 3
        mixed = hashlib.sha256(f"{key}:{candidate.finding_id}".encode()).hexdigest()
        return (rank, mixed, candidate.index)

    return sorted((candidate for candidate in found if candidate is not None), key=place)


def _candidates(ask: StabilityAsk) -> list[_Candidate]:
    """The candidates of a run, in the order they are asked about.

    Without an option of the evaluation these are the dismissals of
    ``_wanted`` and ``_wanted_for_a_person`` and the findings of the model's own of
    ``_wanted_net_new``, in the order of ``_in_order``. The switch ``stability_when_c2_failed`` puts
    the dismissals ``_wanted`` names for it after them.

    ``stability_for_every_dismissal`` is the evaluation's option, and only
    the evaluation sets it. With it every grounded dismissal is a candidate
    (``_measured``): at every severity, for every reason code and whatever
    ``c2`` gave or whether it was run. The candidates are then two groups,
    each in the order of ``_in_order``. First the ones a gate result depends
    on the ``c3`` of: a dismissal that needs only ``c3`` to count (``_wanted``
    without the switch), one it takes to a person and a finding of the model's own that cites a rule
    which blocks. Then the ones asked about only to be measured: every other
    grounded dismissal, and with the switch a dismissal ``_wanted`` names for
    it (with the contract's floors, which require ``c1`` at every severity,
    that is a grounded dismissal already). The step takes the candidates in
    this order under one cap and one deadline, so every call for the first
    group is made before any call for the second, and the first group is
    asked about exactly as in a run with neither option.

    The option changes no gate result. A candidate of the second group is a
    grounded dismissal that is in neither of those, which is one of three: its
    reason code is ``other`` at critical, which the table refuses before it reads
    a check; its severity does not require ``c3``, so the table does not read it;
    or another check it needs is missing or did not pass, which the table refuses
    whatever ``c3`` says. In
    each the row is the same with a ``c3``, without one and whatever it
    says; only the lines of the record differ. A candidate of the second group
    that the cap left out, or whose runs were not completed, gets no check
    and is counted, as one of the first group is.

    Anchor: the first group is chosen by ``_wanted`` without the switch and
    by ``_wanted_net_new``, as in a run with neither option: from checks code
    wrote, the severity the scan wrote and the default branch's manifest,
    next to the verdict's ``disposition`` and ``reason_code`` enums. The
    second is chosen by ``_measured``, from the ``c1`` check code wrote, the
    finding triage holds and the same two enums. A model's verdict, and the
    head bytes the checks were computed on, decide whether a dismissal is a
    candidate, as they do without the option. The option gives neither a way
    into the first group or ahead of it: the first group and its order are
    those of a run without it.
    """
    options = ask.options
    key = options.order_source()
    switch = options.stability_when_c2_failed
    blocking = blocking_rules(ask.ctx.manifest)
    net_new = [_wanted_net_new(blocking, entry) for entry in ask.net_new]
    needed: list[_Candidate | None] = []
    measured: list[_Candidate | None] = []
    for entry in ask.verdicts:
        candidate = _wanted(ask.ctx, entry, when_c2_failed=False)
        if candidate is None:
            candidate = _wanted_for_a_person(ask.ctx, entry)
        if candidate is not None:
            needed.append(candidate)
            continue
        if switch:
            candidate = _wanted(ask.ctx, entry, when_c2_failed=True)
        if candidate is None and options.stability_for_every_dismissal:
            candidate = _measured(entry)
        measured.append(candidate)
    return [*_in_order([*needed, *net_new], key), *_in_order(measured, key)]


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
    reaches the run that exists to leave prose out. Removed lines stay as they
    are in the first kind of file: their text is the merge base's, which the
    author of the pull request did not write there.
    """
    files: list[FileLines] = []
    blanked: set[str] = set()
    for file in parts.files:
        if not file.ranges:
            files.append(file)
            continue
        texts = _blanked_texts(file, head)
        if texts is None:
            texts = ("",) * len(file.texts)
            if file.removed:
                file = replace(file, removed=(), withheld=None)
        else:
            blanked.add(file.path)
        files.append(replace(file, texts=texts))
    fixed = FixedParts(manifest_slice=parts.fixed.manifest_slice)
    return _ProseFree(
        parts=InputParts(fixed=fixed, findings=parts.findings, files=tuple(files)),
        blanked=frozenset(blanked),
    )


def cwe_family(cwe: str | None) -> str | None:
    """What two CWEs must share to count as the same weakness (D-17).

    The category of the contract's severity map when the map has a rule for
    the CWE; a CWE the map does not know is a family of its own, named by its
    number. ``None`` for an id whose number code does not take.
    """
    number = None if cwe is None else cwe_number(cwe)
    if number is None:
        return None
    written = f"CWE-{number}"
    category = cwe_category(written)
    return written if category is CweCategory.OTHER else f"category:{category.value}"


def _dismisses(candidate: _Candidate, answer: Verdict) -> bool:
    """Whether a further answer dismisses the finding for the first verdict's reason."""
    own = [verdict for verdict in answer.verdicts if verdict.finding_id == candidate.finding_id]
    return bool(own) and all(
        verdict.disposition is Disposition.FALSE_POSITIVE
        and verdict.reason_code == candidate.reason
        for verdict in own
    )


def _reports(candidate: _Candidate, answer: Verdict) -> bool:
    """Whether a further answer reports the finding of the model's own again:
    a claim in the same file, of the same CWE family, on lines that overlap the
    lines of any claim the finding was made from."""
    finding = candidate.finding
    family = cwe_family(finding.cwe)
    if finding.lines is None or family is None:
        return False
    places = (finding.lines, *candidate.places)
    return any(
        claim.cited_file == finding.file
        and cwe_family(claim.cwe) == family
        and any(lines_overlap(claim.cited_lines, lines) for lines in places)
        for claim in answer.net_new_findings
    )


def _agrees(candidate: _Candidate, answer: Verdict) -> bool:
    if candidate.reason is None:
        return _reports(candidate, answer)
    return _dismisses(candidate, answer)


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
        self._calls_left = min(MAX_STABILITY_CALLS, max(0, ask.options.max_stability_calls))
        self.envelopes: list[VerdictEnvelope] = []
        self.verdict_checks: dict[int, Check] = {}
        self.net_new_checks: dict[int, Check] = {}
        self.no_c3: dict[int, str] = {}
        self._ended: dict[int, NoStability] = {}
        """For a chunk whose runs gave no verdict, why."""
        self._why = NoStability.NO_ANSWER
        self.not_completed = 0
        self.skipped_by_cap = 0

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
        came back (the retries ended, no provider answered, the deadline), or
        one with an entry that was dropped for its length: what it said about
        the candidate may be what is missing.

        The call is handed the smaller of the options' call timeout and the
        time left. Only a run that gave a strict ``Verdict`` leaves an envelope.
        """
        left = self._deadline - self._options.clock()
        self._why = NoStability.DEADLINE
        if not left > 0:
            return None
        options = replace(self._options, call_timeout_s=min(self._options.call_timeout_s, left))
        self._calls_left -= 1
        answer = call.ask_chunk(
            self._ask.llm, parts, seed=seed, options=options, deadline=self._deadline
        )
        self._why = _WAITED.get(answer.error_kind, NoStability.NO_ANSWER)
        if answer.envelope is None or not answer.strict or answer.over_cap:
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

    def _none(self, candidate: _Candidate, why: NoStability) -> None:
        """Count a candidate that gets no check, and keep why for a verdict."""
        if why is NoStability.CAP:
            self.skipped_by_cap += 1
        else:
            self.not_completed += 1
        if candidate.reason is not None:
            self.no_c3[candidate.index] = why.value

    def _write(self, candidate: _Candidate, check: Check) -> None:
        checks = self.net_new_checks if candidate.reason is None else self.verdict_checks
        checks[candidate.index] = check

    def take(self, candidate: _Candidate) -> None:
        """Decide one candidate: a check, or a count of why there is none.

        In this order: no rebuilt chunk has the input of its first call, not
        completed; code cannot take the prose out of its own file, ``c3`` not
        passed for a dismissal and not completed for a finding of the model's
        own, with no call; the runs of its chunk were not made yet and
        fewer than ``CALLS_PER_CHUNK`` calls are left under the cap, skipped;
        otherwise the chunk's two runs, made once and shared.
        """
        chunk = self._chunk_of(candidate)
        if chunk is None:
            self._none(candidate, NoStability.INPUT)
            return
        if candidate.finding.file not in self._without_prose(chunk).blanked:
            if candidate.reason is None:
                self.not_completed += 1
                return
            self._write(candidate, _not_passed(StabilityDetail.PROSE_NOT_REMOVED))
            return
        if chunk not in self._answers:
            if self._calls_left < CALLS_PER_CHUNK:
                self._none(candidate, NoStability.CAP)
                return
            self._answers[chunk] = self._run(chunk)
            self._ended[chunk] = self._why
        answers = self._answers[chunk]
        if answers is None:
            self._none(candidate, self._ended[chunk])
            return
        agreed = all(_agrees(candidate, answer) for answer in answers)
        self._write(candidate, _PASSED if agreed else _not_passed(StabilityDetail.RUNS_DISAGREE))


def stability_step(ask: StabilityAsk) -> StabilityOutcome:
    """Run the stability check where it can change the gate, and say what was done.

    Candidates (D-15): a dismissal that needs only ``c3`` to count
    (``_wanted``; with the evaluation's switch also one whose ``c2`` failed), a
    dismissal of a high finding that ``c3`` takes from blocked to a person
    (``_wanted_for_a_person``) and a grounded finding of the model's own that
    cites a rule which blocks (``_wanted_net_new``). With the evaluation's option
    ``stability_for_every_dismissal`` every other grounded dismissal is a
    candidate too (``_measured``), asked about after those; the option changes
    no gate result (``_candidates``). No candidate, or a run that is known to
    be ineligible: no chunk is built and no call is made.

    The two runs belong to a chunk, not to a verdict: the chunk of a
    candidate is the one whose rebuilt input has the digest and the finding
    ids of the envelope its verdict came in, and two candidates of one chunk
    share its runs. The first further run sends that input again with another
    seed. The second sends it without the author's prose (``_prose_free``)
    and with a third seed. A candidate whose own file could not have its
    prose taken out gets ``c3`` not passed with ``prose-not-removed`` when it is
    a dismissal, which then counts for nothing. A finding of the model's own
    gets no check there, because the gate would read a ``c3`` that did not pass
    as runs that disagreed, and the author writes the file. No call is made for
    a chunk in which every candidate is of that kind.

    Agreement (D-17). For a dismissal: each further answer has a verdict for
    the finding that is ``false_positive`` with the first verdict's reason
    code. For a finding of the model's own: each further answer holds a claim
    in the finding's file, of its CWE family (``cwe_family``) and on lines
    that overlap its lines. Both agree: ``c3`` passed. Otherwise
    ``runs-disagree``. A run that gave no strict ``Verdict`` (the retries
    ended, a typed error, the deadline) means the check was not completed: no
    check is written for the candidates of that chunk, they are counted, and
    the second run is not made after a first that gave none. Every further
    run that gave a strict ``Verdict`` is an envelope of the outcome, in call
    order. ``verified`` is never changed.

    Limits (D-18). The candidates are taken in the order of ``_in_order``;
    with ``stability_for_every_dismissal`` the ones a gate result depends on
    come first and the ones that are only measured after them, each group in
    that order. The cap counts calls of the request path, two for a chunk,
    and is the smaller of ``MAX_STABILITY_CALLS`` and
    ``options.max_stability_calls``; a candidate whose chunk was not run when
    fewer than two calls are left is counted as skipped and gets no check, so
    an entry with a ``c3`` check was decided and one the cap left out has
    none. All waiting ends at the deadline of ``options.verify``, or
    ``DEFAULT_STABILITY_BUDGET_S`` after the start of the step when the
    options name none; it is looked at before every call, and no call is
    handed a timeout longer than the time left.

    Anchors: which verdicts are asked about again is decided from checks code
    wrote, the severity the scan wrote and the default branch's manifest; the
    input of each run is rebuilt by code from the head checkout and matched
    to the ``input_digest`` code recorded for the first call; the answers are
    compared by enum values, a finding id and a file path that code put into
    the request, a CWE category of the contract's severity map and line
    numbers. The pull request and the model choose none of these. They do
    choose what the runs answer, and agreement of runs of one model lowers
    random error only: the gate never dismisses on ``c3`` in place of ``c1`` or
    ``c2``.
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
        net_new_checks=step.net_new_checks,
        envelopes=tuple(step.envelopes),
        not_completed=step.not_completed,
        skipped_by_cap=step.skipped_by_cap,
        no_c3=step.no_c3,
    )
