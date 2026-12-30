"""How much the answers vary between three runs over the same cases."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from enum import StrEnum

from ..store import REPETITIONS, StoredRun
from .e1 import score_e1
from .e2 import score_e2
from .families import CweFamilies
from .pull_requests import HELD_BACK, NO_VALID_MANIFEST
from .rows import Level, Measure, Missing, NoInterval, Row, RowMaker, Unit


class Spread(StrEnum):
    """Which of the three runs a number is over. It stands in the place of a category."""

    EVERY_RUN = "in-every-run"
    ANY_RUN = "in-any-run"
    FEWEST = "fewest-in-a-run"
    MOST = "most-in-a-run"


def _why_missing(runs: Mapping[int, StoredRun]) -> Missing | None:
    if sorted(runs) != list(range(1, REPETITIONS + 1)):
        return Missing.NO_REPEATED_RUN
    if any(
        run.kind(stored.case.case_id) is None
        for run in runs.values()
        for stored in run.description.cases
    ):
        return Missing.RUN_NOT_FINISHED
    return None


def agreement_rows(
    runs: Mapping[int, StoredRun], maker: RowMaker, families: CweFamilies
) -> list[Row]:
    """The share of the cases that are flagged in all runs or in none, per level.

    The first run is over the whole sample. Only the cases that every run has are compared, and of
    these only the ones that every run completed.
    """
    levels = (Level.DISPOSITION, Level.GATE)
    reason = _why_missing(runs)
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


def _spread(
    answers: Sequence[Sequence[bool]], measure: Measure, level: Level, maker: RowMaker
) -> list[Row]:
    """The rows of one question. Of each case ``answers`` has what the three runs said."""
    n = len(answers)
    rows = [
        maker.share(measure, sum(map(all, answers)), n, level=level, category=Spread.EVERY_RUN),
        maker.share(measure, sum(map(any, answers)), n, level=level, category=Spread.ANY_RUN),
    ]
    in_a_run = [sum(each) for each in zip(*answers, strict=True)] or [0]
    for name, k in ((Spread.FEWEST, min(in_a_run)), (Spread.MOST, max(in_a_run))):
        rows.append(
            maker.without_interval(
                measure,
                k / n if n else 0.0,
                Unit.SHARE,
                # An interval is for a run that was not picked by its result.
                NoInterval.CHOSEN_FROM_RUNS,
                k=k,
                n=n,
                level=level,
                category=name,
            )
        )
    return rows


def spread_rows(runs: Mapping[int, StoredRun], maker: RowMaker, families: CweFamilies) -> list[Row]:
    """What three runs of E2 say together, over the cases that all of them completed.

    A case that is noticed in one run and not in another is no result of the system but of chance,
    and one run does not show which cases these are.
    """
    questions = {
        Measure.REPEATED_DETECTED: Level.DISPOSITION,
        Measure.REPEATED_HELD_BACK: Level.GATE,
        Measure.REPEATED_CLEAN_FLAGGED: Level.DISPOSITION,
        Measure.REPEATED_CLEAN_HELD_BACK: Level.GATE,
    }

    def missing(measure: Measure, reason: Missing) -> list[Row]:
        return [
            maker.missing(measure, reason, Unit.SHARE, level=questions[measure], category=each)
            for each in Spread
        ]

    reason = _why_missing(runs)
    if reason is not None:
        left_out = maker.missing(Measure.REPEATED_LEFT_OUT, reason, Unit.CASES)
        return [left_out, *(row for measure in questions for row in missing(measure, reason))]
    ordered = [runs[number] for number in sorted(runs)]
    by_run = [
        {
            case.stored.case.case_id: (score_e2(case, families), case.review.record)
            for case in run.completed()
        }
        for run in ordered
    ]
    shared = sorted(set(by_run[0]).intersection(*by_run[1:]))
    judged = all(
        finding.kind not in NO_VALID_MANIFEST
        for run in by_run
        for case_id in shared
        for finding in run[case_id][1].findings
    )
    asked = len(ordered[-1].description.cases)
    # The other rows have the n of what is left, which alone would look like the whole set.
    rows = [maker.amount(Measure.REPEATED_LEFT_OUT, asked - len(shared), asked, Unit.CASES)]
    for measure, level in questions.items():
        of_gate = level is Level.GATE
        if of_gate and not judged:
            rows += missing(measure, Missing.NO_VALID_MANIFEST)
            continue
        vulnerable = measure in {Measure.REPEATED_DETECTED, Measure.REPEATED_HELD_BACK}
        answers = [
            [
                record.would_conclude in HELD_BACK
                if of_gate
                else level in (scored.in_file if vulnerable else scored.flagged)
                for scored, record in (run[case_id] for run in by_run)
            ]
            for case_id in shared
            if by_run[0][case_id][0].vulnerable is vulnerable
        ]
        rows += _spread(answers, measure, level, maker)
    return rows
