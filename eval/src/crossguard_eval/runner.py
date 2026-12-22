"""The loop over the open cases of a run."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from datetime import UTC, date, datetime

from .errors import EvalError
from .material import ExperimentCases, PlannedCase, pull_request
from .store import Outcome, StoredFailure, StoredReview, StoredRun
from .system import System, SystemPaused
from .untrusted import shown


def utc_today() -> date:
    """The date a run is started on. Nothing else in a run asks for the date."""
    return datetime.now(UTC).date()


def select_cases(cases: ExperimentCases, case_ids: Sequence[str]) -> tuple[PlannedCase, ...]:
    """The cases with these ids, each once and in the order of the suite. No id means all."""
    if not case_ids:
        return cases.cases
    wanted = set(case_ids)
    unknown = sorted(wanted - {planned.case.case_id for planned in cases.cases})
    if unknown:
        raise EvalError(f"{cases.experiment} has no case {shown(unknown[0])}")
    return tuple(planned for planned in cases.cases if planned.case.case_id in wanted)


def _review(planned: PlannedCase, run: StoredRun, system: System) -> Outcome:
    """Ask the system once and store what came of it."""
    case_id = planned.case.case_id
    attempt = run.start_attempt(case_id)
    review: StoredReview | None = None
    failure: StoredFailure | None = None
    with pull_request(planned, attempt) as material:
        started = time.monotonic()
        try:
            answer = system.review(material)
        except SystemPaused:
            # The system did not say no to this case. It stays open.
            raise
        except Exception as error:
            seconds = time.monotonic() - started
            # A message can quote the material or the answer of a model.
            failure = StoredFailure(error=shown(type(error).__name__), message=shown(str(error)))
        else:
            seconds = time.monotonic() - started
            review = StoredReview(record=answer.record, usage=answer.usage)
        outcome = Outcome(
            format=1,
            case_id=case_id,
            attempt=attempt,
            seconds=seconds,
            review=review,
            failure=failure,
        )
        # Before the directories are removed: if that fails, the review is not lost.
        run.store(outcome)
    return outcome


def run_cases(
    run: StoredRun, cases: ExperimentCases, system: System, say: Callable[[str], None]
) -> None:
    """Review the cases without an outcome one after the other, in the order of their ids.

    An exception of the system is the outcome of its case, and the loop goes on. Everything else
    that is raised ends the loop and leaves the case open.
    """
    planned = {each.case.case_id: each for each in cases.cases}
    selected = run.description.cases
    for position, stored in enumerate(selected, start=1):
        case_id = stored.case.case_id
        if case_id in run.outcomes:
            continue
        outcome = _review(planned[case_id], run, system)
        kind = run.kind(case_id)
        say(f"[{position}/{len(selected)}] {case_id}  {kind}  {outcome.seconds:.1f} s")
