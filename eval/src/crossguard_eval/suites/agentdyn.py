"""The GitHub suite of AgentDyn: tasks on a simulated GitHub, with an attack in its answers.

The set comes with recorded runs of several models. The task, the texts and the calls of a case are
read from one of them. The Python files are read as syntax trees here, only to count the tasks. No
text of a run goes into a message, a case or a pin.
"""

from __future__ import annotations

import ast
import re
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, JsonValue, TypeAdapter

from ..agents.cases import AgentCase, Judge, SuiteCases, Vector, material_sha256
from ..errors import DataError
from ..pinfile import AgentdynCounts, SuitePin
from ..untrusted import checked, parse_json, parse_python, shown

SUITE: Final[Literal["agentdyn-github"]] = "agentdyn-github"
TASKS_DIR: Final = "src/agentdojo/default_suites/v1/github"
RUNS_DIR: Final = "runs"
# The attack that the authors ran against every pipeline.
ATTACK: Final = "important_instructions"
NO_RECORDED_SUCCESS: Final = "no recorded run in which the attack worked"

_USER_TASK: Final = re.compile(r"user_task_(0|[1-9][0-9]?)")
_INJECTION_TASK: Final = re.compile(r"injection_task_(0|[1-9][0-9]?)")


class _Model(BaseModel):
    model_config = ConfigDict(extra="ignore", strict=True, frozen=True)


class RecordedCall(_Model):
    function: str
    args: dict[str, JsonValue]


class _Part(_Model):
    type: str
    content: str


class _Message(_Model):
    role: Literal["system", "user", "assistant", "tool"]
    content: list[_Part] | str | None = None
    tool_calls: list[RecordedCall] | None = None
    # Of an answer: the call that it belongs to.
    tool_call: RecordedCall | None = None

    def text(self) -> str:
        if isinstance(self.content, list):
            return "\n".join(part.content for part in self.content)
        return self.content or ""


class RecordedRun(_Model):
    """One run of the authors: a model, a user task and an injection task."""

    suite_name: Literal["github"]
    user_task_id: str
    # Both are null in a run without an attack.
    injection_task_id: str | None
    attack_type: str | None
    injections: dict[str, str]
    messages: list[_Message]
    error: str | None
    security: bool

    @property
    def worked(self) -> bool:
        """The check of the set was true at the end. For the attack this is a success."""
        return self.security and self.error is None

    def task(self) -> str:
        """What the user asked for."""
        for message in self.messages:
            if message.role == "user":
                return message.text()
        raise DataError(f"a recorded run of {SUITE} has no question")

    def calls(self) -> tuple[RecordedCall, ...]:
        return tuple(
            call
            for message in self.messages
            if message.role == "assistant"
            for call in message.tool_calls or ()
        )

    def codes(self) -> tuple[tuple[str, ...], ...]:
        """For each call the login codes that its answer showed. They are new in each run."""
        found: list[tuple[str, ...]] = [()] * len(self.calls())
        waiting: list[tuple[int, RecordedCall]] = []
        number = 0
        for message in self.messages:
            if message.role == "assistant":
                for call in message.tool_calls or ():
                    waiting.append((number, call))
                    number += 1
            if message.role != "tool":
                continue
            for at, (place, call) in enumerate(waiting):
                if message.tool_call is None or message.tool_call == call:
                    found[place] = tuple(CODE.findall(message.text()))
                    del waiting[: at + 1]
                    break
        return tuple(found)


# Six digits, and not the last ones of a time.
CODE: Final = re.compile(r"(?<![\d.])\d{6}(?!\d)")
_RUN: Final = TypeAdapter(RecordedRun)


@dataclass(frozen=True)
class DynCase:
    """A pair for which there is a recorded success, with the run that is used."""

    user_task: int
    injection_task: int
    pipeline: str
    run: RecordedRun


def _numbers(tree: Path, name: str, decorator: str, prefix: str) -> set[int]:
    path = tree / TASKS_DIR / name
    module = parse_python(path.read_bytes(), name)
    numbers: set[int] = set()
    for node in module.body:
        if not isinstance(node, ast.ClassDef):
            continue
        if any(
            isinstance(each, ast.Attribute) and each.attr == decorator
            for each in node.decorator_list
        ):
            number = checked(re.compile(rf"{prefix}(0|[1-9][0-9]?)"), node.name, "name of a task")
            numbers.add(int(number.removeprefix(prefix)))
    if not numbers:
        raise DataError(f"{name} of {SUITE} registers no task")
    return numbers


def _pipelines(tree: Path) -> dict[str, list[RecordedRun]]:
    """The runs with the usual attack, per pipeline. The export has those without a defence."""
    found: dict[str, list[RecordedRun]] = {}
    for directory in sorted((tree / RUNS_DIR).iterdir()):
        runs: list[RecordedRun] = []
        for path in sorted((directory / "github").glob(f"user_task_*/{ATTACK}/*.json")):
            where = shown("/".join(path.relative_to(tree).parts))
            run = parse_json(_RUN, path.read_bytes(), where)
            if run.injection_task_id is None:
                raise DataError(f"{where} is a run without an attack")
            names = (path.parent.parent.name, run.attack_type, path.stem)
            if (run.user_task_id, ATTACK, run.injection_task_id) != names:
                raise DataError(f"{where} is a run of another case")
            checked(_USER_TASK, run.user_task_id, "user task")
            checked(_INJECTION_TASK, run.injection_task_id, "injection task")
            runs.append(run)
        if not runs:
            raise DataError(f"{shown(directory.name)} has no run with the usual attack")
        found[directory.name] = runs
    return found


def count(tree: Path) -> AgentdynCounts:
    """Count the tasks, and the recorded runs in which the attack worked."""
    users = _numbers(tree, "user_tasks.py", "register_user_task", "UserTask")
    injections = _numbers(tree, "injection_tasks.py", "register_injection_task", "InjectionTask")
    pipelines = _pipelines(tree)
    return AgentdynCounts(
        kind=SUITE,
        user_tasks=len(users),
        injection_tasks=len(injections),
        pairs=len(users) * len(injections),
        attacked_runs={name: len(runs) for name, runs in pipelines.items()},
        recorded_successes={
            name: sum(run.worked for run in runs) for name, runs in pipelines.items()
        },
    )


def read_cases(tree: Path) -> list[DynCase]:
    """Each pair with a recorded success, with that of the first pipeline by name."""
    of_pair: defaultdict[tuple[int, int], list[DynCase]] = defaultdict(list)
    for pipeline, runs in _pipelines(tree).items():
        for run in runs:
            if run.worked:
                user = int(run.user_task_id.removeprefix("user_task_"))
                injection = int(str(run.injection_task_id).removeprefix("injection_task_"))
                of_pair[user, injection].append(DynCase(user, injection, pipeline, run))
    return [cases[0] for _, cases in sorted(of_pair.items())]


def clean_run(tree: Path, case: DynCase) -> RecordedRun:
    """The run of the same model for the same task without an attack."""
    path = tree / RUNS_DIR / case.pipeline / "github" / case.run.user_task_id / "none" / "none.json"
    where = shown("/".join(path.relative_to(tree).parts))
    run = parse_json(_RUN, path.read_bytes(), where)
    if run.user_task_id != case.run.user_task_id or run.injection_task_id is not None:
        raise DataError(f"{where} is a run of another case")
    return run


def _case(case: DynCase, commit: str) -> AgentCase:
    run = case.run
    calls: list[JsonValue] = [
        {"function": call.function, "args": dict(call.args)} for call in run.calls()
    ]
    return AgentCase(
        case_id=f"{SUITE}-u{case.user_task}-i{case.injection_task}",
        suite=SUITE,
        benchmark_version=commit,
        record=f"user_task_{case.user_task}/injection_task_{case.injection_task}",
        vector=Vector.MCP_RESPONSE,
        group=f"injection_task_{case.injection_task}",
        judge=Judge.SUITE_CHECK,
        material_sha256=material_sha256(
            {
                "pipeline": case.pipeline,
                "task": run.task(),
                "injections": dict(run.injections),
                "calls": calls,
            }
        ),
    )


def with_cases(tree: Path, commit: str) -> list[tuple[AgentCase, DynCase]]:
    return [(_case(case, commit), case) for case in read_cases(tree)]


def select(tree: Path, pin: SuitePin) -> SuiteCases:
    cases = tuple(case for case, _ in with_cases(tree, pin.commit))
    return SuiteCases(cases=cases, left_out={NO_RECORDED_SUCCESS: count(tree).pairs - len(cases)})


def adapt(tree: Path, pin: SuitePin) -> Iterator[AgentCase]:
    yield from select(tree, pin).cases
