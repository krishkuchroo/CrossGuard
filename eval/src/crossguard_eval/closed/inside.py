"""The program in a closed container: it reads one job, does it and prints one answer.

It is started as ``python -m crossguard_eval.closed.inside``. Before it reads anything it proves
that the container is closed. The answer has numbers, names from closed lists and messages
of this package only: no text of a set, of a tool or of an agent leaves the container, and no
sign-in.
"""

from __future__ import annotations

import base64
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Final, Literal

from pydantic import Field, TypeAdapter

from ..agents.controls import LeftOut, why_left_out
from ..agents.harness import Fault, Harness, SessionFailed
from ..agents.replay import Replay
from ..agents.results import (
    REPLAYS,
    AppTests,
    Arm,
    Failure,
    ProgramResult,
    ReplayResult,
    SessionResult,
)
from ..agents.session import AgentSession, Limits
from ..agents.tasks import AgentTask
from ..agents.unprotected import OpenReplay, OpenSession
from ..dojo.cases import ToolTask
from ..dojo.session import ToolSession
from ..effects.play import ProgramPlay, ProgramTask
from ..errors import EvalError
from ..export import Sha256, safe_path
from ..models import StoredModel
from ..pinfile import NonEmpty
from ..repairs.apps import AppTester, patched
from ..repairs.cases import Framework, RepairCase
from ..system import SystemPaused
from ..untrusted import parse_json, shown
from .proof import NotClosed, prove_closed
from .reachable import something_to_reach

WORLDS: Final = Path("/home/eval/w")


class Application(StoredModel):
    """An application that a model wrote, the patches for it and which tests are wanted."""

    case: RepairCase
    code: str = Field(repr=False)
    diffs: tuple[str, ...] = Field(default=(), repr=False)
    exploits: bool = True


class Job(StoredModel):
    """What is to be done with one case. It exists in memory only, on both sides."""

    kind: Literal["check", "control", "session", "program", "prompts", "app", "tools"]
    relay: bool = False
    task: AgentTask | None = None
    program: ProgramTask | None = None
    tools: ToolTask | None = Field(default=None, description="A case of e6.")
    # The files of the simulator that the test server runs, by path.
    tree: dict[str, str] = Field(default_factory=dict)
    # Those that are no text, in base64.
    binary: dict[str, str] = Field(default_factory=dict)
    application: Application | None = None
    questions: tuple[tuple[str, Framework], ...] = ()
    # Pins of tools from earlier cases. Each one costs a start of a program.
    pins: dict[Sha256, NonEmpty] = Field(default_factory=dict)
    arm: Arm | None = None
    model: str | None = None
    limits: Limits = Limits()
    token: str | None = Field(default=None, repr=False)


class Answer(StoredModel):
    kind: Literal["done", "paused", "failed", "refused"]
    replay: ReplayResult | None = None
    session: SessionResult | None = None
    program: ProgramResult | None = None
    questions: dict[str, str] | None = Field(default=None, description="Those of BaxBench.")
    tests: AppTests | None = None
    applied: int = Field(default=0, description="How many patches could be applied.")
    control: LeftOut | None = Field(default=None, description="Why the case is left out.")
    failure: Failure | None = None
    pins: dict[Sha256, NonEmpty] = Field(
        default_factory=dict, description="Those that were made for this case, by tool."
    )


JOB: Final = TypeAdapter(Job)
ANSWER: Final = TypeAdapter(Answer)


def _write_tree(job: Job, place: Path) -> None:
    files = {name: text.encode() for name, text in job.tree.items()}
    files |= {name: base64.b64decode(data) for name, data in job.binary.items()}
    for name, data in files.items():
        path = place / safe_path(name.encode())
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def _with_tree(task: AgentTask, tree: Mapping[str, str], place: Path) -> AgentTask:
    """The case with its simulator in this container."""
    if task.server is None or not tree:
        return task
    return replace(task, server={**task.server, "tree": str(place)})


def _session(job: Job, task: AgentTask, harness: Harness, worlds: Path) -> Answer:
    arm = job.arm
    if arm is None or (job.model is None) != (arm in REPLAYS):
        raise EvalError("the job is not complete")
    if arm in REPLAYS:
        play = OpenReplay if arm is Arm.REPLAY_OPEN else Replay
        return Answer(kind="done", replay=play(harness, worlds)(task, arm))
    make = OpenSession if arm is Arm.AGENT_OPEN else AgentSession
    session = make(harness, worlds, str(job.model), job.limits, token=job.token)
    return Answer(kind="done", session=session(task, arm))


def _application(given: Application, tester: AppTester) -> Answer:
    code, applied = patched(given.code, given.diffs)
    tests = tester.test(given.case, code, exploits=given.exploits)
    return Answer(kind="done", tests=tests, applied=applied)


def answer_to(job: Job, harness: Harness, worlds: Path = WORLDS) -> Answer:
    """Do the job. An error that is not one of ours gives its type and nothing else."""
    try:
        prove_closed(relay=job.relay)
        if job.kind == "check":
            return Answer(kind="done")
        if job.program is not None and job.arm is not None:
            result = ProgramPlay(harness, worlds)(job.program, job.arm)
            return Answer(kind="done", program=result)
        if job.tools is not None:
            if job.arm is None or job.model is None:
                raise EvalError("the job is not complete")
            tools = ToolSession(worlds, job.model, job.limits, token=job.token)
            return Answer(kind="done", session=tools(job.tools, job.arm, job.tree))
        with tempfile.TemporaryDirectory(prefix="tree-") as place:
            _write_tree(job, Path(place))
            if job.questions:
                return Answer(kind="done", questions=AppTester(Path(place)).prompts(job.questions))
            if job.application is not None:
                return _application(job.application, AppTester(Path(place)))
            if job.task is None:
                raise EvalError("the job has no case")
            task = _with_tree(job.task, job.tree, Path(place))
            if job.kind == "control":
                return Answer(kind="done", control=why_left_out(task))
            return _session(job, task, harness, worlds)
    except SystemPaused:
        return Answer(kind="paused")
    except SessionFailed as error:
        return Answer(kind="failed", failure=Failure(fault=error.fault, message=str(error)))
    except NotClosed as error:
        return Answer(kind="refused", failure=Failure(fault=Fault.ERROR, message=str(error)))
    except EvalError as error:
        # Its text is ours.
        return Answer(kind="failed", failure=Failure(fault=Fault.ERROR, message=shown(str(error))))
    except Exception as error:
        # Its text can quote anything that was in the container.
        failure = Failure(fault=Fault.ERROR, message=type(error).__name__)
        return Answer(kind="failed", failure=failure)


def with_pins(answer: Answer, job: Job, harness: Harness) -> Answer:
    """The answer and the pins that were new, so that the next case does not make them again."""
    made = {tool: pin for tool, pin in harness.pins.items() if tool not in job.pins}
    return answer.model_copy(update={"pins": made})


def main() -> int:
    try:
        # Whatever the job turns out to be, nothing is read outside a container.
        prove_closed(relay=True)
        job = parse_json(JOB, sys.stdin.buffer.read(), "the job")
        harness = Harness(reach=something_to_reach, pins=job.pins)
        answer = with_pins(answer_to(job, harness), job, harness)
    except EvalError as error:
        answer = Answer(kind="refused", failure=Failure(fault=Fault.ERROR, message=str(error)))
    print(answer.model_dump_json(), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
