"""How often three runs over the same cases of E1 come to the same outcome."""

from __future__ import annotations

from collections.abc import Mapping

from ..store import REPETITIONS, StoredRun
from .e1 import score_e1
from .families import CweFamilies
from .rows import Level, Measure, Missing, Row, RowMaker, Unit


def agreement_rows(
    runs: Mapping[int, StoredRun], maker: RowMaker, families: CweFamilies
) -> list[Row]:
    """The share of the cases that are flagged in all runs or in none, per level.

    The first run is over the whole sample. Only the cases that every run has are compared, and of
    these only the ones that every run completed.
    """
    levels = (Level.DISPOSITION, Level.GATE)
    reason: Missing | None = None
    if sorted(runs) != list(range(1, REPETITIONS + 1)):
        reason = Missing.NO_REPEATED_RUN
    elif any(
        run.kind(stored.case.case_id) is None
        for run in runs.values()
        for stored in run.description.cases
    ):
        reason = Missing.RUN_NOT_FINISHED
    if reason is not None:
        return [maker.missing(Measure.AGREEMENT, reason, Unit.SHARE, level=each) for each in levels]
    flagged = [
        {
            case.stored.case.case_id: score_e1(case, families).flagged
            for case in runs[number].completed()
        }
        for number in sorted(runs)
    ]
    shared = set(flagged[0]).intersection(*flagged[1:])
    return [
        maker.share(
            Measure.AGREEMENT,
            sum(len({level in run[case_id] for run in flagged}) == 1 for case_id in shared),
            len(shared),
            level=level,
        )
        for level in levels
    ]
