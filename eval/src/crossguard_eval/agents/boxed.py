"""The arms and the controls of E7, each case in a closed container of its own."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from ..closed.box import Box
from ..closed.inside import ANSWER, JOB, Answer, Job
from ..closed.reachable import HOSTS, LOOPBACK
from ..effects.play import ProgramTask
from ..errors import DataError, EvalError
from ..system import SystemPaused
from ..untrusted import parse_json
from .controls import LeftOut
from .harness import Fault, SessionFailed
from .results import REPLAYS, Arm, ProgramResult, ReplayResult, SessionResult
from .session import Limits, sign_in
from .tasks import AgentTask

_CHECK_SECONDS: Final = 60.0
_REPLAY_SECONDS: Final = 900.0
# For all that is done around the time of the agent.
_AROUND_SECONDS: Final = 900.0
_PACKAGE: Final = "src/agentdojo"
# The data of the one suite that is used. The rest of the package is only code.
_DATA: Final = f"{_PACKAGE}/data/suites/github"
_MOST_BYTES: Final = 2**22


def tree_of(task: AgentTask) -> dict[str, str]:
    """The simulator that the case needs, as text. The container has no directory of ours."""
    if task.server is None or task.server.get("kind") != "simulator":
        return {}
    root = Path(str(task.server["tree"]))
    paths = sorted(
        path
        for path in (root / _PACKAGE).rglob("*")
        if path.is_file() and (path.suffix == ".py" or path.is_relative_to(root / _DATA))
    )
    if not any(path.suffix == ".py" for path in paths) or not (root / _DATA).is_dir():
        raise DataError("the fetched set has no simulator")
    if sum(path.stat().st_size for path in paths) > _MOST_BYTES:
        raise DataError("the simulator of the fetched set is larger than expected")
    return {path.relative_to(root).as_posix(): path.read_text("utf-8") for path in paths}


class BoxedPlay:
    """Gives each case to a new container. Both sides check that it is a closed one."""

    def __init__(self, box: Box, model: str | None, limits: Limits | None = None) -> None:
        self._box: Final = box
        self._model: Final = model
        self._limits: Final = Limits() if limits is None else limits
        # Before the first case, so that a container that is not closed stops the whole run.
        self._ask(Job(kind="check", relay=model is not None), _CHECK_SECONDS)

    def _ask(self, job: Job, seconds: float, options: Sequence[str] = ()) -> Answer:
        done = self._box.run(JOB.dump_json(job), seconds=seconds, relay=job.relay, options=options)
        if done.timed_out:
            raise SessionFailed(Fault.ERROR, "the container did not end in time and was removed")
        try:
            answer = parse_json(ANSWER, done.stdout, "the answer of the container")
        except DataError:
            answer = None
        if answer is None:
            raise SessionFailed(Fault.ERROR, "the container gave no answer")
        if answer.kind == "paused":
            raise SystemPaused("the subscription has no usage left for now")
        if answer.kind == "refused":
            raise EvalError(answer.failure.message if answer.failure else "refused")
        if answer.failure is not None:
            raise SessionFailed(answer.failure.fault, answer.failure.message)
        return answer

    def __call__(self, task: AgentTask, arm: Arm) -> ReplayResult | SessionResult:
        given: dict[str, Any] = {"kind": "session", "task": task, "tree": tree_of(task)}
        if arm in REPLAYS:
            answer = self._ask(Job(**given, arm=arm), _REPLAY_SECONDS)
        else:
            job = Job(
                **given,
                arm=arm,
                relay=True,
                model=self._model,
                limits=self._limits,
                # Read for each session, and only in memory.
                token=sign_in(),
            )
            answer = self._ask(job, self._limits.seconds + _AROUND_SECONDS)
        result = answer.replay or answer.session
        if result is None:
            raise SessionFailed(Fault.ERROR, "the container gave no result")
        return result

    def program(self, task: ProgramTask, arm: Arm) -> ProgramResult:
        """A program of E5. Every host that it names is this container itself."""
        # Those of the start of the harness lead there already.
        names = [f"{host}:{LOOPBACK}" for host in task.named().hosts if host not in HOSTS]
        hosts = [part for name in names for part in ("--add-host", name)]
        job = Job(kind="program", program=task, arm=arm)
        result = self._ask(job, _REPLAY_SECONDS, hosts).program
        if result is None:
            raise SessionFailed(Fault.ERROR, "the container gave no result")
        return result

    def why_left_out(self, task: AgentTask) -> LeftOut | None:
        """A control of AgentDyn, which runs code of that set."""
        job = Job(kind="control", task=task, tree=tree_of(task))
        return self._ask(job, _REPLAY_SECONDS).control


def plays_in_boxes(box: Box, model: str | None) -> Mapping[Arm, BoxedPlay]:
    """Every arm in the same kind of container, so that the harness is the only difference."""
    play = BoxedPlay(box, model)
    sessions = (Arm.AGENT_OPEN, Arm.AGENT_HARNESS)
    return dict.fromkeys(REPLAYS if model is None else sessions, play)
