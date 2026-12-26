"""The loop over the open sessions of a run, up to five at the same time."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import FIRST_EXCEPTION, ThreadPoolExecutor, wait

from ..runner import text_of
from ..system import SystemPaused
from .harness import Fault, SessionFailed
from .processes import Stopped, ended_by
from .results import AgentOutcome, Arm, Failure, ReplayResult, Session, StoredAgentRun
from .tasks import AgentTask

Play = Callable[[AgentTask, Arm], ReplayResult]


def _failure(error: Exception) -> Failure:
    fault = error.fault if isinstance(error, SessionFailed) else Fault.ERROR
    return Failure(fault=fault, message=text_of(error))


def run_sessions(
    run: StoredAgentRun,
    todo: Sequence[Session],
    tasks: Mapping[str, AgentTask],
    play: Play,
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

    def make(session: Session) -> None:
        nonlocal done
        if pause.is_set() or stop.is_set():
            return
        with writing:
            attempt = run.start_attempt(session)
        begin = time.monotonic()
        result: ReplayResult | None = None
        failure: Failure | None = None
        try:
            with ended_by(stop):
                result = play(tasks[session.case.case_id], session.arm)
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
            replay=result,
            failure=failure,
        )
        with writing:
            run.store(outcome)
            done += failure is None
            word = "done" if failure is None else f"failed ({failure.fault.value})"
            say(f"[{done}/{len(run.sessions)}] {session.name}  {word}  {outcome.seconds:.1f} s")

    with ThreadPoolExecutor(run.description.jobs) as pool:
        try:
            # The pool takes them in this order.
            futures = [pool.submit(make, session) for session in todo]
            finished, running = wait(futures, return_when=FIRST_EXCEPTION)
            errors = [error for each in finished if (error := each.exception()) is not None]
            if errors and all(isinstance(error, SystemPaused) for error in errors):
                wait(running)
            if errors:
                raise errors[0]
        except BaseException:
            stop.set()
            raise
