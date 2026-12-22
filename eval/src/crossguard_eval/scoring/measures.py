"""The rows of one run."""

from __future__ import annotations

from collections import Counter
from statistics import median

from ..store import OutcomeKind, RunDescription, StoredRun
from .e1 import e1_case, e1_rows
from .e2 import e2_case, e2_rows
from .families import load_families
from .pull_requests import pull_request_rows
from .rows import Measure, Row, RowMaker, Unit


def check_labels(description: RunDescription) -> None:
    """Refuse a run with a case that could not be scored, before anything is reviewed."""
    for stored in description.cases:
        match description.experiment:
            case "e1":
                e1_case(stored)
            case "e2":
                e2_case(stored)


def run_rows(run: StoredRun) -> list[Row]:
    """How far the run is, then what was measured over its completed cases."""
    description = run.description
    selected = len(description.cases)
    kinds = Counter(run.kind(stored.case.case_id) for stored in description.cases)
    maker = RowMaker(description.system, description.benchmark_version, finished=kinds[None] == 0)
    seconds = [case.seconds for case in run.completed()]
    rows = [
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
    match description.experiment:
        case "e1":
            rows += e1_rows(run, maker, load_families())
        case "e2":
            rows += e2_rows(run, maker, load_families())
    return rows + pull_request_rows(run, maker)
