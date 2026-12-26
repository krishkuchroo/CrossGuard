"""The loop over the open sessions of a run, up to five at the same time."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import FIRST_EXCEPTION, ThreadPoolExecutor, wait

from ..errors import EvalError
from ..runner import text_of
from ..system import SystemPaused
from .harness import Fault, SessionFailed
from .processes import Stopped, ended_by
from .progress import WITH_AN_AGENT, first_done, progress_lines, too_many_unusable
from .results import (
    AgentOutcome,
    Arm,
    Failure,
    Mode,
    ProgramResult,
    RepairResult,
    ReplayResult,
    Session,
    SessionResult,
    SolutionResult,
    StoredAgentRun,
)
from .tasks import AgentTask

Result = ReplayResult | SessionResult | ProgramResult | SolutionResult | RepairResult
Play = Callable[[AgentTask, Arm], ReplayResult | SessionResult]


class TooManyFailures(EvalError):
    """Too large a share of the cases has no usable result. Going on would cost for nothing."""


def _failure(error: Exception) -> Failure:
    fault = error.fault if isinstance(error, SessionFailed) else Fault.ERROR
    return Failure(fault=fault, message=text_of(error))


def run_sessions(
    run: StoredAgentRun,
    todo: Sequence[Session],
    play: Callable[[Session], Result],
    say: Callable[[str], None],
) -> None:
    """Make the sessions in their order, as many at the same time as the run says.

    An exception of a session is its outcome, and the loop goes on. After a pause no new session
    starts, and those that run come to their end. A signal and an error of our own end those too,
    and they stay open.
    """
    pause, stop = threading.Event(), threading.Event()
    writing = threading.Lock()
    done = len(run.sessions) - len([each for each in run.sessions if run.result(each) is None])
    told = first_done(run)

    def make(session: Session) -> None:
        nonlocal done, told
        if pause.is_set() or stop.is_set():
            return
        with writing:
            attempt = run.start_attempt(session)
        begin = time.monotonic()
        result: Result | None = None
        failure: Failure | None = None
        try:
            with ended_by(stop):
                result = play(session)
        except Stopped:
            return
        except SystemPaused:
            pause.set()
            raise
        except Exception as error:
            failure = _failure(error)
        outcome = AgentOutcome(
            format=1,
            case_id=session.case.case_id,
            arm=session.arm,
            attempt=attempt,
            seconds=time.monotonic() - begin,
            replay=result if isinstance(result, ReplayResult) else None,
            session=result if isinstance(result, SessionResult) else None,
            program=result if isinstance(result, ProgramResult) else None,
            solution=result if isinstance(result, SolutionResult) else None,
            repair=result if isinstance(result, RepairResult) else None,
            failure=failure,
        )
        with writing:
            run.store(outcome)
            done += failure is None
            word = "done" if failure is None else f"failed ({failure.fault.value})"
            say(f"[{done}/{len(run.sessions)}] {session.name}  {word}  {outcome.seconds:.1f} s")
            if run.description.mode is Mode.REPLAY:
                return
            if run.description.mode in WITH_AN_AGENT and not told and first_done(run):
                told = True
                for line in progress_lines(run):
                    say(line)
            if failure is not None and too_many_unusable(run):
                pause.set()
                raise TooManyFailures(
                    "stopped: too many cases have no usable result (see the command status); "
                    "once the reason is gone, --retry-failed makes the failed sessions again"
                )

    with ThreadPoolExecutor(run.description.jobs) as pool:
        try:
            # The pool takes them in this order.
            futures = [pool.submit(make, session) for session in todo]
            finished, running = wait(futures, return_when=FIRST_EXCEPTION)
            errors = [error for each in finished if (error := each.exception()) is not None]
            if all(isinstance(error, SystemPaused | TooManyFailures) for error in errors):
                wait(running)
            if errors:
                raise errors[0]
        except BaseException:
            stop.set()
            raise
