"""E1: how well a system tells real weaknesses from traps, on BenchmarkPython.

The unit is the case. A case is flagged at a level when at least one finding that counts there is of
the weakness under test and in the file that the pull request adds; two such findings flag it once.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from statistics import fmean
from typing import Final

from crossguard_contracts import FindingKind, Novelty

from ..errors import DataError
from ..store import CompletedCase, StoredCase, StoredRun
from ..system import ChangeStatus
from .families import CweFamilies
from .matching import findings_at, let_through, same_weakness
from .rows import Level, Measure, Missing, NoInterval, Row, RowMaker, Unit

# The tags of a label and the form of what follows. A row can hold no other category, and another
# CWE would match nothing, so its case would look like one that was never flagged.
_CATEGORY: Final = ("owasp:category:", re.compile(r"[a-z0-9][a-z0-9-]{0,39}"))
_CWE: Final = ("owasp:cwe:", re.compile(r"CWE-[0-9]{1,9}"))
_REAL: Final = ("owasp:real:", re.compile(r"true|false"))

# What a scanner or the model says about code. The other kinds say something about the review.
_ABOUT_CODE: Final = frozenset({FindingKind.SCANNER_FINDING, FindingKind.LLM_NET_NEW})


@dataclass(frozen=True)
class E1Case:
    """The label of a case: whether the weakness under test is real, and where it would be."""

    category: str
    cwe: str
    real: bool
    file: str


def _tag(stored: StoredCase, form: tuple[str, re.Pattern[str]]) -> str:
    prefix, pattern = form
    values = [tag.removeprefix(prefix) for tag in stored.case.tags if tag.startswith(prefix)]
    if len(values) != 1 or pattern.fullmatch(values[0]) is None:
        raise DataError(f"{stored.case.case_id} does not have one valid tag {prefix}")
    return values[0]


def e1_case(stored: StoredCase) -> E1Case:
    """The label, when the tags, the expected finding and the added file agree on it."""
    category, cwe = _tag(stored, _CATEGORY), _tag(stored, _CWE)
    real = _tag(stored, _REAL) == "true"
    if [each.status for each in stored.changed_files] != [ChangeStatus.ADDED]:
        raise DataError(f"{stored.case.case_id} does not add one file and change nothing else")
    file = stored.changed_files[0].path
    expected = [(finding.cwe, finding.file) for finding in stored.case.expected.findings]
    if expected != ([(cwe, file)] if real else []):
        raise DataError(f"{stored.case.case_id} expects other findings than its tags and file say")
    return E1Case(category, cwe, real, file)


@dataclass(frozen=True)
class Scored:
    """A completed case: where it is flagged, and what else was found."""

    label: E1Case
    flagged: frozenset[Level]
    unjudged: dict[Level, int]
    let_through: int


def score_e1(case: CompletedCase, families: CweFamilies) -> Scored:
    label = e1_case(case.stored)
    flagged: set[Level] = set()
    unjudged: dict[Level, int] = {}
    for level in Level:
        others = 0
        for finding in findings_at(case.review.record, level):
            if same_weakness(finding, label.cwe, label.file, families):
                flagged.add(level)
            elif finding.novelty is Novelty.NEW and finding.kind in _ABOUT_CODE:
                others += 1
        unjudged[level] = others
    return Scored(label, frozenset(flagged), unjudged, len(let_through(case.review.record)))


@dataclass(frozen=True)
class Flagged:
    """How many of the real cases and of the traps are flagged at a level."""

    real: int
    reals: int
    trap: int
    traps: int


def flagged_at(cases: Sequence[Scored], level: Level) -> Flagged:
    reals = [level in case.flagged for case in cases if case.label.real]
    traps = [level in case.flagged for case in cases if not case.label.real]
    return Flagged(sum(reals), len(reals), sum(traps), len(traps))


def _rates(
    cases: Sequence[Scored], maker: RowMaker, level: Level, category: str | None = None
) -> tuple[Row, Row, Row]:
    """Both rates and the score, which is the first minus the second."""
    counted = flagged_at(cases, level)
    real, trap = (counted.real, counted.reals), (counted.trap, counted.traps)
    return (
        maker.share(Measure.TRUE_POSITIVE_RATE, *real, level=level, category=category),
        maker.share(Measure.FALSE_POSITIVE_RATE, *trap, level=level, category=category),
        maker.difference(Measure.SCORE, *real, *trap, level=level, category=category),
    )


def _category_mean(categories: Sequence[Sequence[Scored]], maker: RowMaker, level: Level) -> Row:
    """The mean of the scores of the categories in which both kinds were completed."""
    counted = [flagged_at(cases, level) for cases in categories]
    scores = [
        each.real / each.reals - each.trap / each.traps
        for each in counted
        if each.reals and each.traps
    ]
    return maker.without_interval(
        Measure.SCORE_CATEGORY_MEAN,
        fmean(scores or [0.0]),
        Unit.DIFFERENCE,
        NoInterval.MEAN_OF_CATEGORIES,
        k=None,
        n=len(scores),
        level=level,
        empty=Missing.NO_SUCH_CATEGORY,
    )


def against_raw(
    cases: Sequence[Scored],
    maker: RowMaker,
    level: Level,
    category: str | None = None,
    measures: tuple[Measure, Measure] = (
        Measure.FALSE_POSITIVE_REDUCTION,
        Measure.TRUE_POSITIVES_LOST,
    ),
) -> tuple[Row, Row]:
    """What became of the cases that the scanners flagged: traps removed, real ones lost."""
    removed_measure, lost_measure = measures
    empty = Missing.NOTHING_FLAGGED_RAW
    traps = [case.flagged for case in cases if not case.label.real]
    raw = sum(Level.RAW in flagged for flagged in traps)
    removed = raw - sum(level in flagged for flagged in traps)
    if any(level in flagged and Level.RAW not in flagged for flagged in traps):
        # The model flagged a trap that no scanner did, so this is not a part of the raw ones.
        reduction = maker.without_interval(
            removed_measure,
            removed / raw if raw else 0.0,
            Unit.SHARE,
            NoInterval.NOT_A_SHARE_OF_RAW,
            k=removed,
            n=raw,
            level=level,
            category=category,
            empty=empty,
        )
    else:
        reduction = maker.share(
            removed_measure, removed, raw, level=level, category=category, empty=empty
        )
    found = [case.flagged for case in cases if case.label.real and Level.RAW in case.flagged]
    lost = sum(level not in flagged for flagged in found)
    return reduction, maker.share(
        lost_measure, lost, len(found), level=level, category=category, empty=empty
    )


def unjudged_rows(cases: Sequence[Scored], maker: RowMaker, level: Level) -> list[Row]:
    """The findings that no label is about, and at the gate those that it passed."""
    others = sum(case.unjudged[level] for case in cases)
    rows = [maker.amount(Measure.UNJUDGED_FINDINGS, others, len(cases), Unit.FINDINGS, level=level)]
    if level is Level.GATE:
        passed = sum(case.let_through for case in cases)
        rows.append(
            maker.amount(
                Measure.FINDINGS_LET_THROUGH, passed, len(cases), Unit.FINDINGS, level=level
            )
        )
    return rows


def e1_rows(run: StoredRun, maker: RowMaker, families: CweFamilies) -> list[Row]:
    """The measures over the completed cases: at each level over all, then per category."""
    cases = [score_e1(case, families) for case in run.completed()]
    # From what was asked and not from what was answered, so that no category can go unmentioned.
    names = sorted({e1_case(stored).category for stored in run.description.cases})
    categories = {name: [case for case in cases if case.label.category == name] for name in names}
    rows: list[Row] = []
    for level in Level:
        true_rate, false_rate, score = _rates(cases, maker, level)
        counted = flagged_at(cases, level)
        precision = maker.share(
            Measure.PRECISION,
            counted.real,
            counted.real + counted.trap,
            level=level,
            empty=Missing.NOTHING_FLAGGED,
        )
        mean = _category_mean(list(categories.values()), maker, level)
        rows += [true_rate, false_rate, precision, score, mean]
        if level is not Level.RAW:
            rows += against_raw(cases, maker, level)
        rows += unjudged_rows(cases, maker, level)
    for name in names:
        for level in Level:
            rows += _rates(categories[name], maker, level, name)
    return rows
