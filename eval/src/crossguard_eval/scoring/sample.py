"""E1 over the cases that the scanners flagged: what the verifier and the gate made of them.

These cases were chosen because they were flagged, so no number over them is a rate of the
benchmark. The measures have names of their own, and the usual ones are not made.
"""

from __future__ import annotations

from ..store import StoredRun
from .e1 import against_raw, e1_case, flagged_at, score_e1, unjudged_rows
from .families import CweFamilies
from .rows import Level, Measure, Missing, Row, RowMaker, Unit

_AGAINST_RAW = (Measure.SAMPLE_FALSE_POSITIVE_REDUCTION, Measure.SAMPLE_TRUE_POSITIVES_LOST)


def sample_rows(run: StoredRun, maker: RowMaker, families: CweFamilies) -> list[Row]:
    """The measures over the completed cases of a sample: over all, then per category."""
    cases = [score_e1(case, families) for case in run.completed()]
    # What the scanners do not flag this time can neither be removed nor lost.
    again = [case for case in cases if Level.RAW in case.flagged]
    rows = [
        maker.amount(
            Measure.SAMPLE_NOT_FLAGGED_AGAIN,
            len(cases) - len(again),
            len(cases),
            Unit.CASES,
            level=Level.RAW,
        )
    ]
    for level in Level:
        counted = flagged_at(cases, level)
        rows.append(
            maker.share(
                Measure.SAMPLE_PRECISION,
                counted.real,
                counted.real + counted.trap,
                level=level,
                empty=Missing.NOTHING_FLAGGED,
            )
        )
        if level is not Level.RAW:
            rows += against_raw(again, maker, level, measures=_AGAINST_RAW)
        rows += unjudged_rows(cases, maker, level)
    # From what was asked and not from what was answered, so that no category can go unmentioned.
    for name in sorted({e1_case(stored).category for stored in run.description.cases}):
        of_it = [case for case in again if case.label.category == name]
        for level in (Level.DISPOSITION, Level.GATE):
            rows += against_raw(of_it, maker, level, name, _AGAINST_RAW)
    return rows
