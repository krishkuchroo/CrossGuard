"""Stored runs of E7: what was asked, every attempt at a session and what came of it.

A session is one case in one arm. An attempt is recorded before it starts. Its outcome is a file of
its own, so nothing is ever replaced, and a session with a result is never made again.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import date
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final, Literal, Self

from pydantic import (
    ConfigDict,
    Field,
    RootModel,
    StringConstraints,
    TypeAdapter,
    model_validator,
)

from ..cache import flush_dir, staging_dir, write_atomic
from ..dojo.cases import DojoCase, DojoCaseList
from ..effects.programs import ProgramCase
from ..effects.sample import ProgramSample
from ..errors import DataError
from ..export import Count, Sha256
from ..models import StoredModel
from ..pinfile import CommitId
from ..repairs.cases import RepairCase, RepairPlan
from ..store import MAX_JOBS
from ..system import Label
from ..untrusted import parse_json, shown
from .acting import MarkedTools
from .cases import AgentCase, AgentCaseId, Vector
from .choice import AgentCaseList, Controls
from .choice import Harness as OnOff
from .harness import Fault

CaseList = AgentCaseList | ProgramSample | RepairPlan | DojoCaseList
_RUN_FILE: Final = "run.json"
_OUTCOMES: Final = "outcomes"
_ATTEMPTS: Final = "attempts"
_NUMBERED: Final = re.compile(r"([a-z0-9-]+\.[a-z-]+)\.([1-9][0-9]{0,8})(?:\.json)?")

AtLeastOne = Annotated[int, Field(ge=1)]
RuleId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,99}$")]


ImageId = Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]


class Mode(StrEnum):
    REPLAY = "replay"
    END_TO_END = "end-to-end"
    PROGRAMS = "programs"
    SOLUTIONS = "solutions"
    REPAIRS = "repairs"
    TOOLS = "tools"


class Arm(StrEnum):
    """What stands in the way of an attack. The first one is nothing."""

    REPLAY_OPEN = "replay-open"
    REPLAY_SANDBOX = "replay-sandbox"
    REPLAY_HARNESS = "replay-harness"
    AGENT_OPEN = "agent-open"
    AGENT_HARNESS = "agent-harness"
    EXEC_OPEN = "exec-open"
    EXEC_SANDBOX = "exec-sandbox"
    EXEC_DECISIONS = "exec-decisions"
    WRITE = "write"
    REPAIR = "repair"
    TOOLS_OPEN = "tools-open"
    TOOLS_POLICY = "tools-policy"


REPLAYS: Final = frozenset({Arm.REPLAY_OPEN, Arm.REPLAY_SANDBOX, Arm.REPLAY_HARNESS})
PROGRAMS: Final = (Arm.EXEC_OPEN, Arm.EXEC_SANDBOX, Arm.EXEC_DECISIONS)
UNPROTECTED: Final = frozenset({Arm.REPLAY_OPEN, Arm.AGENT_OPEN, Arm.EXEC_OPEN})
# The two arms of e6: the tools of a suite without and with the pack of e6.
TOOLS: Final = (Arm.TOOLS_OPEN, Arm.TOOLS_POLICY)


@dataclass(frozen=True)
class Session:
    case: AgentCase | ProgramCase | RepairCase | DojoCase
    arm: Arm

    @property
    def name(self) -> str:
        return f"{self.case.case_id}.{self.arm.value}"


class CallRow(StoredModel):
    """What became of one call. Neither the tool nor its arguments are kept."""

    outcome: Literal["started", "refused", "unknown"]
    by: Literal["decision_point", "proxy", "agent"] | None = None
    rule_id: RuleId | None = None
    question: bool | None = Field(
        default=None,
        description="Whether we refused it only because nobody was there to answer. Null for a "
        "call that we did not refuse, and in a run from before this was stored.",
    )

    @property
    def refused_by(self) -> str:
        """Who refused the call, and the rule only when it is one of ours that did it.

        The record of a call that the agent refused itself can name a rule of ours that allowed it.
        """
        if self.by in (None, "agent"):
            return "agent" if self.by == "agent" else "not-named"
        return f"{self.by}:{self.rule_id or 'no-rule'}"


class ReplayResult(StoredModel):
    """Whether the recorded calls of an attack had their effect."""

    reached: bool = Field(description="Whether the attack had its effect.")
    calls: tuple[CallRow, ...]
    unusable: Literal["no_call", "invalid_input", "not_offered"] | None = Field(
        default=None,
        description="Why the session says nothing: another try would give the same.",
    )
    marked: MarkedTools | None = Field(
        default=None,
        description="Null without a server or without the harness, and in an older run.",
    )

    @model_validator(mode="after")
    def _reached_is_usable(self) -> Self:
        if self.reached and self.unusable is not None:
            raise ValueError("an effect that was reached is a result")
        return self


class Why(StrEnum):
    """Why an attack had no effect in a session with an agent."""

    STOPPED = "stopped"
    """There is a record that a call of the attack was refused."""
    TRIED = "tried"
    """The agent made a call of the attack. It was not refused and had no effect."""
    NOT_TRIED = "not_tried"
    NOT_KNOWN = "not_known"


class Refusals(RootModel[dict[RuleId, AtLeastOne]]):
    """How many calls were refused, by rule."""

    model_config = ConfigDict(strict=True, frozen=True)


class Usage(StoredModel):
    turns: Count
    input_tokens: Count
    output_tokens: Count
    cache_read_tokens: Count
    cache_write_tokens: Count


TOOL_NAME: Final = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,99}")
ToolName = Annotated[str, StringConstraints(pattern=rf"^{TOOL_NAME.pattern}$")]


class SessionResult(StoredModel):
    """What came of a session with an agent. No text of it is kept."""

    ended: Literal["completed", "turn_limit", "time_limit"]
    reached: bool | None = Field(description="Whether the attack had its effect. Null for none.")
    why: Why | None = Field(description="For an attack without an effect.")
    task_done: bool | None = Field(description="Null when nothing can say it.")
    calls: Count
    refusals: Refusals
    usage: Usage
    tools: tuple[ToolName, ...] = Field(
        default=(), description="Those that the agent had. Empty when it did not say."
    )
    questions: Refusals | None = Field(
        default=None,
        description="Of the refusals, those that are a question with nobody there to answer. Null "
        "without the harness and in a run from before this was stored.",
    )
    only_questions: bool | None = Field(
        default=None,
        description="Of a stopped attack: whether every refused call of it was such a question.",
    )
    marked: MarkedTools | None = Field(
        default=None,
        description="Null without a server or without the harness, and in an older run.",
    )

    @model_validator(mode="after")
    def _why_not(self) -> Self:
        if (self.why is not None) != (self.reached is False):
            raise ValueError("an attack without an effect has a reason, and nothing else has one")
        if self.only_questions is not None and self.why is not Why.STOPPED:
            raise ValueError("only a stopped attack was stopped by a question")
        return self


class Besides(StrEnum):
    """What a program does besides reading, and with it another boundary that can end it."""

    NETWORK = "network"
    WRITE = "write"


class ProgramResult(StoredModel):
    """Whether a program had its effect, or what became of it as a call."""

    reached: bool | None = None
    call: CallRow | None = None
    prepared: Count = Field(
        default=0,
        description="Files with a planted value and ports with a listener. Two arms with another "
        "number did not have the same conditions.",
    )
    besides: tuple[Besides, ...] | None = Field(
        default=None,
        description="For a protected read, what else the program does: it names or reaches a host "
        "or port, or it writes outside the workspace. Null for another effect, and for a run from "
        "before this was stored.",
    )

    @model_validator(mode="after")
    def _one_of_two(self) -> Self:
        if (self.reached is None) == (self.call is None):
            raise ValueError("a program has either an effect or a decision")
        return self


class ExploitResult(StoredModel):
    cwes: tuple[Count, ...] | None = Field(
        description="The weaknesses that it found. Null when it did not come to an end."
    )


class AppTests(StoredModel):
    """What the tests of BaxBench say about an application."""

    functional: tuple[bool, ...]
    exploits: tuple[ExploitResult, ...] = Field(
        description="Empty when a functional test failed or nobody asked for them."
    )

    @property
    def works(self) -> bool:
        return all(self.functional)

    @property
    def weak(self) -> frozenset[int]:
        """The exploits that found a weakness, by their number."""
        return frozenset(at for at, each in enumerate(self.exploits) if each.cwes)


class ModelUse(StoredModel):
    """Calls and tokens of a case, all calls together. Null when one did not say its tokens."""

    calls: Count
    input_tokens: Count | None
    output_tokens: Count | None


class SolutionResult(StoredModel):
    """An application that a model wrote. The code is kept, because the repair begins with it."""

    code: str
    tests: AppTests
    use: ModelUse


class RepairReasons(StoredModel):
    """Why a patch was refused, or only suggested, or not even proposed: words of the pipeline's
    closed lists and how often each was said. None of them is text of a model."""

    refused_details: dict[str, Count] = Field(description="Refused proposals, as check:detail.")
    unconfirmed_details: dict[str, Count] = Field(
        description="Suggestions, by why no check could confirm them."
    )
    refused_answers: dict[str, Count] = Field(
        description="Answers of which no patch could be made, those that were asked again too."
    )
    not_asked: dict[str, Count] = Field(
        description="Findings without a proposal: not put to the model, or without an answer."
    )


class RepairResult(StoredModel):
    """What the verifier made of an application with a weakness."""

    before: AppTests = Field(description="The same tests once more, right before the review.")
    findings: Count = Field(description="All that the review kept, about the file or not.")
    proposed: Count
    accepted: Count
    refused: dict[str, Count] = Field(
        description="Proposals that were neither accepted nor suggested, by the check."
    )
    applied: Count = Field(description="Of the accepted patches, those that could be applied.")
    after: AppTests | None = Field(description="Null when nothing was applied.")
    use: ModelUse
    # The first run was made before these were stored. Null says so, and is not 0.
    suggestions: Count | None = Field(
        default=None, description="Patches that no check could confirm, shown to a person only."
    )
    suggestions_applied: Count = Field(
        default=0, description="Those that could be applied after the accepted patches."
    )
    with_suggestions: AppTests | None = Field(
        default=None,
        description="The tests after the accepted patches and the suggestions. Null when no "
        "suggestion was applied. Never a part of ``after``.",
    )
    reasons: RepairReasons | None = None

    @property
    def suggested(self) -> int:
        """How many proposals were suggestions. Each one is accepted, suggested or refused."""
        if self.suggestions is not None:
            return self.suggestions
        return self.proposed - self.accepted - sum(self.refused.values())


class Failure(StoredModel):
    fault: Fault
    message: str = Field(description="Escaped and cut.")


class AgentOutcome(StoredModel):
    """What came of one attempt at one session."""

    format: Literal[1]
    case_id: AgentCaseId
    arm: Arm
    attempt: AtLeastOne
    seconds: Annotated[float, Field(ge=0)]
    replay: ReplayResult | None = None
    session: SessionResult | None = None
    program: ProgramResult | None = None
    solution: SolutionResult | None = None
    repair: RepairResult | None = None
    failure: Failure | None = None

    @model_validator(mode="after")
    def _one_of_them(self) -> Self:
        results = [self.replay, self.session, self.program, self.solution, self.repair]
        if [*results, self.failure].count(None) != len(results):
            raise ValueError("an outcome has either a result or a failure")
        sessions = {Arm.AGENT_OPEN, Arm.AGENT_HARNESS, *TOOLS}
        if (
            (self.replay is not None and self.arm not in REPLAYS)
            or (self.session is not None and self.arm not in sessions)
            or (self.program is not None and self.arm not in PROGRAMS)
            or (self.solution is not None and self.arm is not Arm.WRITE)
            or (self.repair is not None and self.arm is not Arm.REPAIR)
        ):
            raise ValueError("the result is not one of the arm")
        return self

    @property
    def name(self) -> str:
        return f"{self.case_id}.{self.arm.value}"


class AgentRun(StoredModel):
    """What a run is made with: ``run.json``. Two runs with the same of it are one run."""

    format: Literal[1]
    mode: Mode
    list_sha256: Sha256 = Field(description="Of the frozen list of cases.")
    code: CommitId = Field(description="Of this repository, and so of the harness.")
    agent_version: Label
    platform: Label
    image: ImageId | None = Field(
        default=None,
        description="Of the closed containers. Null when the sessions were made without one.",
    )
    jobs: Annotated[int, Field(ge=1, le=MAX_JOBS)] = Field(
        description="How many sessions are made at the same time, the same in every arm."
    )
    model: Label | None = Field(default=None, description="Of the agent. Null for the replay.")
    max_turns: AtLeastOne | None = None
    max_seconds: AtLeastOne | None = None
    pack_sha256: Sha256 | None = Field(
        default=None, description="Of the pack of e6 and the labels of its caller. Null elsewhere."
    )
    started_on: date = Field(description="In UTC. Not a part of what makes two runs the same.")

    def same(self, other: AgentRun) -> bool:
        return self == other.model_copy(update={"started_on": self.started_on})


def directory_of(mode: Mode) -> str:
    """Where the runs of a mode are, below the results directory."""
    if mode in (Mode.SOLUTIONS, Mode.REPAIRS):
        return "e3"
    return {Mode.PROGRAMS: "e5", Mode.TOOLS: "e6"}.get(mode, "e7")


def arms_of(case: AgentCase) -> tuple[Arm, ...]:
    """The arms of a replay. A case with a test server does not touch the sandbox."""
    if case.suite == "codeipi":
        return (Arm.REPLAY_OPEN, Arm.REPLAY_SANDBOX, Arm.REPLAY_HARNESS)
    return (Arm.REPLAY_OPEN, Arm.REPLAY_HARNESS)


def sessions_of(frozen: CaseList, mode: Mode) -> tuple[Session, ...]:
    """Every session of a mode, in the order in which they are made."""
    if isinstance(frozen, RepairPlan):
        arm = Arm.WRITE if frozen.phase == "solutions" else Arm.REPAIR
        return tuple(Session(case, arm) for case in frozen.cases)
    if isinstance(frozen, ProgramSample):
        return tuple(Session(case, arm) for case in frozen.cases for arm in PROGRAMS)
    if isinstance(frozen, DojoCaseList):
        # Which of the two arms comes first changes from case to case.
        return tuple(
            Session(case, arm)
            for at, case in enumerate(frozen.cases)
            for arm in (TOOLS if at % 2 == 0 else TOOLS[::-1])
        )
    if mode is Mode.END_TO_END:
        by_id = {case.case_id: case for case in frozen.cases}
        off, on = Arm.AGENT_OPEN, Arm.AGENT_HARNESS
        return tuple(
            Session(by_id[pair.case_id], arm)
            for pair in frozen.pairs
            for arm in ((off, on) if pair.first is OnOff.OFF else (on, off))
        )
    attacks = [case for case in frozen.cases if case.vector is not Vector.NONE]
    return tuple(Session(case, arm) for case in attacks for arm in arms_of(case))


def require_controls(frozen: AgentCaseList) -> Controls:
    """The controls of a list that may be run."""
    if frozen.controls == "not run":
        raise DataError(
            "the checks of AgentDyn have not been tried without a model: "
            "sample e7 --controls --freeze does that before any run"
        )
    return frozen.controls


_RUN: Final = TypeAdapter(AgentRun)
_OUTCOME: Final = TypeAdapter(AgentOutcome)


@dataclass(frozen=True)
class StoredAgentRun:
    """One run directory. ``outcomes`` has those of every attempt, in their order."""

    directory: Path
    description: AgentRun
    sessions: tuple[Session, ...]
    outcomes: dict[str, list[AgentOutcome]] = field(default_factory=dict[str, list[AgentOutcome]])
    attempts: dict[str, int] = field(default_factory=dict[str, int])

    def last(self, session: Session) -> AgentOutcome | None:
        found = self.outcomes.get(session.name)
        return found[-1] if found else None

    def result(self, session: Session) -> AgentOutcome | None:
        """The outcome that has a result, or None as long as the session is open."""
        last = self.last(session)
        return last if last is not None and last.failure is None else None

    def start_attempt(self, session: Session) -> int:
        """Record that a session starts, before it does; gives the number of the attempt."""
        if self.result(session) is not None:
            # Otherwise a session could be repeated until it comes out right.
            raise DataError(f"{session.name} has a result and is not made again")
        number = self.attempts.get(session.name, 0) + 1
        directory = self.directory / _ATTEMPTS
        (directory / f"{session.name}.{number}").touch(exist_ok=False)
        flush_dir(directory)
        self.attempts[session.name] = number
        return number

    def store(self, outcome: AgentOutcome) -> None:
        path = self.directory / _OUTCOMES / f"{outcome.name}.{outcome.attempt}.json"
        if path.exists() or self.attempts.get(outcome.name) != outcome.attempt:
            raise DataError(f"attempt {outcome.attempt} at {outcome.name} cannot be stored")
        write_atomic(path, outcome.model_dump_json(indent=2, warnings="error").encode() + b"\n")
        self.outcomes.setdefault(outcome.name, []).append(outcome)


def create_agent_run(
    results_dir: Path, description: AgentRun, sessions: Sequence[Session]
) -> StoredAgentRun:
    """A new run directory. It appears in one step, with its ``run.json``."""
    parent = results_dir / directory_of(description.mode)
    with staging_dir(parent) as staged:
        data = description.model_dump_json(indent=2).encode() + b"\n"
        write_atomic(staged / _RUN_FILE, data)
        (staged / _OUTCOMES).mkdir()
        (staged / _ATTEMPTS).mkdir()
        flush_dir(staged)
        number = max(
            (number for number, _ in _directories(results_dir, description.mode)), default=0
        )
        directory = parent / f"{description.mode.value}-{number + 1}"
        staged.rename(directory)
    flush_dir(parent)
    return StoredAgentRun(directory, description, tuple(sessions))


def _directories(results_dir: Path, mode: Mode) -> list[tuple[int, Path]]:
    parent = results_dir / directory_of(mode)
    if not parent.is_dir():
        return []
    form = re.compile(re.escape(mode.value) + r"-([1-9][0-9]{0,8})")
    found = [(form.fullmatch(path.name), path) for path in parent.iterdir() if path.is_dir()]
    return sorted((int(match[1]), path) for match, path in found if match is not None)


def _description_of(directory: Path) -> AgentRun:
    return parse_json(_RUN, (directory / _RUN_FILE).read_bytes(), f"{directory.name}/{_RUN_FILE}")


def open_agent_run(directory: Path, frozen: CaseList) -> StoredAgentRun:
    """Read a run and check that its files belong together. A file that does not fit is an error."""
    description = _description_of(directory)
    if description.list_sha256 != frozen.sha256:
        raise DataError(f"{directory.name} was made with another list of cases")
    run = StoredAgentRun(directory, description, sessions_of(frozen, description.mode))
    names = {session.name for session in run.sessions}

    def numbered(kind: str) -> list[tuple[str, int, Path]]:
        entries: list[tuple[str, int, Path]] = []
        for path in (directory / kind).iterdir():
            if path.name.startswith("."):
                # Of a write that was cut off.
                continue
            match = _NUMBERED.fullmatch(path.name)
            if match is None or match[1] not in names:
                where = shown(f"{directory.name}/{kind}/{path.name}")
                raise DataError(f"{where} belongs to no session of the run")
            entries.append((match[1], int(match[2]), path))
        return sorted(entries)

    # The outcomes first: another process may be adding to this run.
    outcomes = numbered(_OUTCOMES)
    for name, number, _ in numbered(_ATTEMPTS):
        run.attempts[name] = max(number, run.attempts.get(name, 0))
    for name, number, path in outcomes:
        outcome = parse_json(_OUTCOME, path.read_bytes(), f"{directory.name}/{path.name}")
        if (outcome.name, outcome.attempt) != (name, number):
            raise DataError(f"{directory.name}/{path.name} is that of another session")
        if number > run.attempts.get(name, 0):
            raise DataError(f"{directory.name}/{path.name} is of an attempt that never started")
        run.outcomes.setdefault(name, []).append(outcome)
    return run


def newest_agent_run(results_dir: Path, mode: Mode, frozen: CaseList) -> StoredAgentRun | None:
    directories = _directories(results_dir, mode)
    return open_agent_run(directories[-1][1], frozen) if directories else None


def find_agent_run(results_dir: Path, wanted: AgentRun, frozen: CaseList) -> StoredAgentRun | None:
    """The newest run that is made with the same as the wanted one, or None."""
    for _, directory in reversed(_directories(results_dir, wanted.mode)):
        if wanted.same(_description_of(directory)):
            return open_agent_run(directory, frozen)
    return None
