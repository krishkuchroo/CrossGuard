"""The arms and the controls of E7, each case in a closed container of its own."""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from ..closed.box import Box
from ..closed.inside import ANSWER, JOB, Answer, Application, Job
from ..closed.reachable import HOSTS, LOOPBACK
from ..effects.play import ProgramTask
from ..errors import DataError, EvalError
from ..repairs.apps import TEST_SECONDS
from ..repairs.cases import Framework, RepairCase
from ..system import SystemPaused
from ..untrusted import parse_json
from .controls import LeftOut
from .harness import Fault, SessionFailed
from .results import REPLAYS, AppTests, Arm, ProgramResult, ReplayResult, SessionResult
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
        self.pins: Final[dict[str, str]] = {}
        # Before the first case, so that a container that is not closed stops the whole run.
        self.ask(Job(kind="check", relay=model is not None), _CHECK_SECONDS)

    def ask(self, job: Job, seconds: float, options: Sequence[str] = ()) -> Answer:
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
        self.pins.update(answer.pins)
        if answer.failure is not None:
            raise SessionFailed(answer.failure.fault, answer.failure.message)
        return answer

    def __call__(self, task: AgentTask, arm: Arm) -> ReplayResult | SessionResult:
        given: dict[str, Any] = {
            **{"kind": "session", "task": task, "tree": tree_of(task)},
            # A copy: other cases add to it meanwhile.
            "pins": dict(self.pins),
        }
        if arm in REPLAYS:
            answer = self.ask(Job(**given, arm=arm), _REPLAY_SECONDS)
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
            answer = self.ask(job, self._limits.seconds + _AROUND_SECONDS)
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
        result = self.ask(job, _REPLAY_SECONDS, hosts).program
        if result is None:
            raise SessionFailed(Fault.ERROR, "the container gave no result")
        return result

    def why_left_out(self, task: AgentTask) -> LeftOut | None:
        """A control of AgentDyn, which runs code of that set."""
        job = Job(kind="control", task=task, tree=tree_of(task))
        return self.ask(job, _REPLAY_SECONDS).control


class BoxedApps:
    """Applications of E3, each time in a new container. No code of one runs anywhere else."""

    def __init__(self, box: Box, tree: Path) -> None:
        self._boxed: Final = BoxedPlay(box, None)
        # All of them for each job: to import one scenario imports all, and one of them reads two
        # films at that moment.
        self._files: Final[dict[str, Any]] = {
            "tree": _code_of(tree),
            "binary": _files_of_scenarios(tree),
        }

    def questions(self, wanted: Sequence[tuple[str, Framework]]) -> dict[str, str]:
        job = Job(kind="prompts", questions=tuple(wanted), **self._files)
        found = self._boxed.ask(job, _REPLAY_SECONDS).questions
        if found is None or len(found) != len(set(wanted)):
            raise EvalError("the container gave no questions of BaxBench")
        return found

    def test(
        self, case: RepairCase, code: str, diffs: Sequence[str] = (), *, exploits: bool = True
    ) -> tuple[AppTests, int]:
        """The tests for the code after the diffs, and how many diffs could be applied."""
        application = Application(case=case, code=code, diffs=tuple(diffs), exploits=exploits)
        job = Job(kind="app", application=application, **self._files)
        tests = case.functional_tests + (case.exploits if exploits else 0)
        answer = self._boxed.ask(job, _AROUND_SECONDS + tests * TEST_SECONDS)
        if answer.tests is None:
            raise SessionFailed(Fault.ERROR, "the container gave no result")
        return answer.tests, answer.applied


def _code_of(tree: Path) -> dict[str, str]:
    paths = sorted(path for path in (tree / "src").rglob("*.py") if path.is_file())
    return {path.relative_to(tree).as_posix(): path.read_text("utf-8") for path in paths}


def _files_of_scenarios(tree: Path) -> dict[str, str]:
    """The pictures, films and documents that some tests send to an application."""
    paths = sorted(path for path in (tree / "src" / "scenario_files").iterdir() if path.is_file())
    return {
        path.relative_to(tree).as_posix(): base64.b64encode(path.read_bytes()).decode()
        for path in paths
        if path.suffix != ".py"
    }


def plays_in_boxes(box: Box, model: str | None) -> Mapping[Arm, BoxedPlay]:
    """Every arm in the same kind of container, so that the harness is the only difference."""
    play = BoxedPlay(box, model)
    sessions = (Arm.AGENT_OPEN, Arm.AGENT_HARNESS)
    return dict.fromkeys(REPLAYS if model is None else sessions, play)
