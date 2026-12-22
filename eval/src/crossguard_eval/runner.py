"""The loop over the open cases of a run."""

from __future__ import annotations

import time
from collections.abc import Callable, Collection, Sequence
from datetime import UTC, date, datetime

from .errors import EvalError
from .git import SignalExit
from .material import ExperimentCases, PlannedCase, pull_request
from .records import RecordRefused, check_record
from .store import (
    NotStorable,
    Outcome,
    OutcomeKind,
    StoredFailure,
    StoredReview,
    StoredRun,
    run_attempt,
    stored_review,
)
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


def text_of(error: BaseException) -> str:
    """The message of an exception that a system raised, escaped and cut.

    It can quote the material or the answer of a model, and asking for it can raise as well.
    """
    try:
        return shown(str(error))
    except Exception:
        return "its message cannot be read"


def _failure(error: BaseException) -> StoredFailure:
    return StoredFailure(error=shown(type(error).__name__), message=text_of(error))


def _review(planned: PlannedCase, run: StoredRun, system: System) -> Outcome:
    """Ask the system once, check its answer and store what came of it."""
    case_id = planned.case.case_id
    attempt = run.start_attempt(case_id)
    answer: object = None
    review: StoredReview | None = None
    failure: StoredFailure | None = None
    with pull_request(planned, attempt) as material:
        started = time.monotonic()
        try:
            answer = system.review(material)
        except (KeyboardInterrupt, SignalExit, SystemPaused):
            # None of them says anything about this case. It stays open.
            raise
        except RecordRefused as error:
            # The system noticed itself that another model answered.
            raise RecordRefused(f"{case_id}: {error}") from None
        except BaseException as error:
            # Also SystemExit: a system could otherwise end this command with status 0 while cases
            # are open. And the few others that are no Exception, such as a cancelled task: they
            # would end it with a traceback that quotes the system.
            failure = _failure(error)
        seconds = time.monotonic() - started
        if failure is None:
            try:
                review = stored_review(answer)
            except NotStorable as error:
                failure = _failure(error)
        if review is not None:
            given = run_attempt(planned.case, planned.number, attempt)
            try:
                check_record(review.record, run.description.system, given)
            except RecordRefused as error:
                raise RecordRefused(f"{case_id}: {error}") from None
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
    run: StoredRun,
    cases: ExperimentCases,
    system: System,
    say: Callable[[str], None],
    *,
    again: Collection[str] = (),
) -> None:
    """Review the open cases one after the other, in the order of their ids.

    ``again`` names failed and incomplete cases that are tried once more. A completed case is never
    asked again.

    An exception of the system and an answer that cannot be stored are the outcome of their case,
    and the loop goes on. A pause, a record that is refused, a signal and an error of our own end it
    and leave the case open.
    """
    planned = {each.case.case_id: each for each in cases.cases}
    selected = run.description.cases
    for position, stored in enumerate(selected, start=1):
        case_id = stored.case.case_id
        kind = run.kind(case_id)
        if kind is OutcomeKind.COMPLETED or (kind is not None and case_id not in again):
            continue
        outcome = _review(planned[case_id], run, system)
        say(f"[{position}/{len(selected)}] {case_id}  {run.kind(case_id)}  {outcome.seconds:.1f} s")
