"""The rows of one run."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import replace

from ..store import REPETITIONS, OutcomeKind, RunDescription, StoredRun
from ..system import SystemIdentity
from .corroboration import corroboration_rows
from .cutoffs import ModelCutoff, load_cutoffs
from .e1 import e1_case, e1_rows
from .e2 import e2_case, e2_rows
from .e4 import e4_case, e4_rows
from .families import CweFamilies, load_families
from .other import other_rows
from .pull_requests import pull_request_rows
from .repeats import agreement_rows, spread_rows
from .rows import Match, Measure, Row, RowMaker
from .sample import sample_rows


def check_labels(description: RunDescription) -> None:
    """Refuse a run with a case that could not be scored, before anything is reviewed."""
    for stored in description.cases:
        match description.experiment:
            case "e1":
                e1_case(stored)
            case "e2":
                e2_case(stored)
            case "e4":
                e4_case(stored)


def cutoff_of(system: SystemIdentity) -> ModelCutoff | None:
    """The training cutoff of the model of a system, when somebody stated it."""
    return None if system.model is None else load_cutoffs().get(system.model.model_id)


def run_rows(run: StoredRun, repetitions: Mapping[int, StoredRun] | None = None) -> list[Row]:
    """How far the run is, then what was measured over its completed cases.

    At the end stand the numbers that depend on a CWE once more, with the same CWE asked for and not
    one of the same family.

    ``repetitions`` are the runs that the last repetition is compared with.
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
    families = load_families()
    rows += _suite_rows(run, maker, families, repetitions)
    exact = replace(maker, match=Match.EXACT)
    again = _suite_rows(run, exact, families.exact(), repetitions)
    return [
        *rows,
        *pull_request_rows(run, maker),
        *other_rows(run, maker, families),
        *(row for row in again if row.match is Match.EXACT),
    ]


def _suite_rows(
    run: StoredRun,
    maker: RowMaker,
    families: CweFamilies,
    repetitions: Mapping[int, StoredRun] | None,
) -> list[Row]:
    """What was found, with one rule for the CWE."""
    description = run.description
    match description.experiment:
        case "e1" if description.selection is not None:
            rows = sample_rows(run, maker, families)
            if description.repetition == REPETITIONS:
                rows += agreement_rows(repetitions or {}, maker, families)
        case "e1":
            rows = e1_rows(run, maker, families)
        case "e2":
            rows = e2_rows(run, maker, families, cutoff_of(description.system))
            if description.repetition == REPETITIONS:
                rows += spread_rows(repetitions or {}, maker, families)
        case "e4":
            # The base cases were chosen by family, so there are no numbers with the exact CWE.
            rows = e4_rows(run, maker, families) if maker.match is Match.FAMILY else []
    return rows + corroboration_rows(run, maker, families)
