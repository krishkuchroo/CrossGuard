"""The rows of one run."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping

from ..store import REPETITIONS, OutcomeKind, RunDescription, StoredRun
from ..system import SystemIdentity
from .cutoffs import ModelCutoff, load_cutoffs
from .e1 import e1_case, e1_rows
from .e2 import e2_case, e2_rows
from .families import load_families
from .other import other_rows
from .pull_requests import pull_request_rows
from .repeats import agreement_rows
from .rows import Measure, Row, RowMaker
from .sample import sample_rows


def check_labels(description: RunDescription) -> None:
    """Refuse a run with a case that could not be scored, before anything is reviewed."""
    for stored in description.cases:
        match description.experiment:
            case "e1":
                e1_case(stored)
            case "e2":
                e2_case(stored)


def cutoff_of(system: SystemIdentity) -> ModelCutoff | None:
    """The training cutoff of the model of a system, when somebody stated it."""
    return None if system.model is None else load_cutoffs().get(system.model.model_id)


def run_rows(run: StoredRun, repetitions: Mapping[int, StoredRun] | None = None) -> list[Row]:
    """How far the run is, then what was measured over its completed cases.

    ``repetitions`` are the runs that the last repetition of a sample is compared with.
    """
    description = run.description
    selected = len(description.cases)
    kinds = Counter(run.kind(stored.case.case_id) for stored in description.cases)
    maker = RowMaker(description.system, description.benchmark_version, finished=kinds[None] == 0)
    rows = [
        maker.progress(Measure.CASES_SELECTED, selected, description.suite_cases),
        maker.progress(Measure.CASES_COMPLETED, kinds[OutcomeKind.COMPLETED], selected),
        maker.progress(Measure.CASES_INCOMPLETE, kinds[OutcomeKind.INCOMPLETE], selected),
        maker.progress(Measure.CASES_FAILED, kinds[OutcomeKind.FAILED], selected),
        maker.progress(Measure.CASES_OPEN, kinds[None], selected),
    ]
    match description.experiment:
        case "e1" if description.selection is not None:
            rows += sample_rows(run, maker, load_families())
            if description.repetition == REPETITIONS:
                rows += agreement_rows(repetitions or {}, maker, load_families())
        case "e1":
            rows += e1_rows(run, maker, load_families())
        case "e2":
            rows += e2_rows(run, maker, load_families(), cutoff_of(description.system))
    return rows + pull_request_rows(run, maker) + other_rows(run, maker)
