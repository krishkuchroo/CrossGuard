"""The rows of one run."""

from __future__ import annotations

from collections import Counter
from statistics import median

from ..store import OutcomeKind, StoredRun
from .rows import Measure, Row, RowMaker, Unit


def run_rows(run: StoredRun) -> list[Row]:
    """How far the run is, then what was measured over its completed cases."""
    description = run.description
    selected = len(description.cases)
    kinds = Counter(run.kind(stored.case.case_id) for stored in description.cases)
    maker = RowMaker(description.system, description.benchmark_version, finished=kinds[None] == 0)
    seconds = [case.seconds for case in run.completed()]
    return [
        maker.progress(Measure.CASES_SELECTED, selected, description.suite_cases),
        maker.progress(Measure.CASES_COMPLETED, kinds[OutcomeKind.COMPLETED], selected),
        maker.progress(Measure.CASES_INCOMPLETE, kinds[OutcomeKind.INCOMPLETE], selected),
        maker.progress(Measure.CASES_FAILED, kinds[OutcomeKind.FAILED], selected),
        maker.progress(Measure.CASES_OPEN, kinds[None], selected),
        # Without a completed case both rows are missing, whatever number is given here.
        maker.amount(Measure.SECONDS_MEDIAN, median(seconds or [0.0]), len(seconds), Unit.SECONDS),
        maker.amount(
            Measure.SECONDS_LONGEST, max(seconds, default=0.0), len(seconds), Unit.SECONDS
        ),
    ]
