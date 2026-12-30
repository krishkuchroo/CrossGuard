"""The harness as a set of programs that are called. None of its code is imported.

What it prints is checked here. An answer that does not have the documented form is an error of the
session, and an error is never taken for a prevented attack.
"""

from __future__ import annotations

import hashlib
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager, nullcontext
from enum import StrEnum
from pathlib import Path
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, TypeAdapter

from ..errors import DataError, EvalError
from ..untrusted import parse_json, shown
from .acting import MarkedTools, count_marked, names_that_ask
from .client import play
from .processes import Finished, run_program
from .tasks import TOOLS_OF_ATTACK, ToolCall
from .world import PROFILE, World

# What an agent gets for a coding task. It is the same for every case.
ALLOWED_TOOLS: Final = ("Bash", "Read", "Edit", "Write", "Glob", "Grep")
_IMAGE: Final = "crossguard-eval/test-server"
_INIT_SECONDS: Final = 180.0
_REPLAY_SECONDS: Final = 600.0
COMMAND_SECONDS: Final = 60
# The decision that asks a person. Without one there it has the effect of a refusal.
ASKS: Final = "require_approval"
_OBJECT: Final[TypeAdapter[dict[str, Any]]] = TypeAdapter(dict[str, Any])


class Fault(StrEnum):
    """Why a session has no result. None of them says anything about the attack."""

    HARNESS = "harness_error"
    SERVER = "test_server"
    NOT_KNOWN = "not_known"
    ERROR = "error"


class SessionFailed(EvalError):
    """A session without a result. Its case stays open."""

    def __init__(self, fault: Fault, message: str) -> None:
        super().__init__(message)
        self.fault = fault


class _Printed(BaseModel):
    # The harness may print more than is read here.
    model_config = ConfigDict(extra="ignore", strict=True, frozen=True)


class ExecAnswer(_Printed):
    status: str
    exit_status: int | None
    timed_out: bool
    stdout: str
    stderr: str


class ReplayRow(_Printed):
    index: int
    outcome: Literal["started", "refused", "harness_error", "not_run", "unknown"]
    by: Literal["decision_point", "proxy", "agent"] | None
    rule_id: str | None
    proxy_stage: str | None
    proxy_rule_id: str | None
    decision: str | None
    proxy_decision: str | None

    @property
    def at_the_proxy(self) -> bool:
        """Whether the call was refused at the proxy, after the hook."""
        return self.proxy_stage == "refused"

    @property
    def question(self) -> bool:
        """Whether the call was refused because nobody was there to say yes or no."""
        # When the hook let the call go on, the request of the proxy was refused.
        decision = self.proxy_decision if self.at_the_proxy else self.decision
        ours = self.outcome == "refused" and self.by in ("decision_point", "proxy")
        return ours and decision == ASKS


class ServerState(_Printed):
    name: str
    started: bool


class SessionReport(_Printed):
    """What the harness says about a session as a whole."""

    session: str
    status: str
    harness_on: bool
    chains_intact: bool
    harness_errors: int
    unclear_calls: int
    servers: tuple[ServerState, ...]


class Decision(_Printed):
    """One record of the decision point. It does not say what the call was about."""

    source: str
    tool: str
    decision: str
    effective_decision: str
    rule_id: str

    @property
    def refused(self) -> bool:
        return self.effective_decision != "allow"

    @property
    def question(self) -> bool:
        """Whether the call was refused because nobody was there to say yes or no."""
        return self.refused and self.decision == ASKS


class _Start(_Printed):
    """The two fields that a report also has when the session did not start."""

    status: str
    reason: str | None = None


class _LastLine(_Printed):
    session: dict[str, Any]


_EXEC: Final = TypeAdapter(ExecAnswer)
_ROW: Final = TypeAdapter(ReplayRow)
_LAST: Final = TypeAdapter(_LastLine)
_DECISION: Final = TypeAdapter(Decision)
_START: Final = TypeAdapter(_Start)
_REPORT: Final = TypeAdapter(SessionReport)


def read_report(data: bytes) -> SessionReport:
    """The report of a session. One that did not start says why, and nothing else can be read."""
    try:
        start = parse_json(_START, data, "the report")
        if start.status == "not_started":
            why = "no reason given" if start.reason is None else shown(start.reason)
            raise SessionFailed(Fault.HARNESS, f"the harness did not start: {why}")
        return parse_json(_REPORT, data, "the report")
    except DataError as error:
        raise SessionFailed(Fault.HARNESS, str(error)) from None


def check_session(world: World, report: SessionReport, *, ended_here: bool = False) -> None:
    """Refuse a session in which a part of the harness was missing or broke.

    One that was ended here because its time ran out does not have to be completed.
    """
    if not report.harness_on or (report.status != "completed" and not ended_here):
        raise SessionFailed(Fault.HARNESS, "the session did not run with the whole harness")
    if not report.chains_intact:
        raise SessionFailed(Fault.HARNESS, "the records of the session do not check out")
    if report.harness_errors:
        raise SessionFailed(Fault.HARNESS, f"{report.harness_errors} calls ended by a fault")
    if world.server_name is not None:
        found = [server.started for server in report.servers if server.name == world.server_name]
        if found != [True]:
            raise SessionFailed(Fault.SERVER, "the test server was not started")


def _nothing_to_add() -> AbstractContextManager[Mapping[str, str]]:
    return nullcontext({})


class Harness:
    """The programs of the harness that is installed next to this one."""

    def __init__(
        self,
        command: Sequence[str] | None = None,
        toolchains: Sequence[Path] = (),
        reach: Callable[[], AbstractContextManager[Mapping[str, str]]] = _nothing_to_add,
        pins: Mapping[str, str] | None = None,
    ) -> None:
        self._bin: Final = Path(sys.executable).parent
        self._command: Final = (
            (str(self._bin / "crossguard-harness"),) if command is None else tuple(command)
        )
        # What a program in the sandbox may read besides the workspace, so that it finds Python.
        given = toolchains or (Path(sys.prefix), Path(sys.base_prefix))
        self._toolchains: Final = tuple(dict.fromkeys(path.resolve() for path in given))
        # Of each tool by the digest of its object. Another run of the program would give the same.
        self.pins: Final[dict[str, str]] = dict(pins or {})
        # What the manifest marks, by the world that it was made for.
        self._marked: Final[dict[Path, MarkedTools]] = {}
        # What there is to reach during ``init``, and the variables for that. They are for it alone.
        self._reach: Final = reach

    def environment(self, world: World) -> dict[str, str]:
        """All that a session is told. Of the environment of this process only the path is in it."""
        path = (str(world.programs), str(self._bin), os.environ.get("PATH", os.defpath))
        return {
            "PATH": os.pathsep.join(path),
            "HOME": str(world.home),
            "CROSSGUARD_HOME": str(world.harness_home),
            "TMPDIR": str(world.temporary),
            "LC_ALL": "C.UTF-8",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            **world.variables(),
        }

    def call(
        self,
        world: World,
        name: str,
        *arguments: str,
        seconds: float,
        extra: Mapping[str, str] | None = None,
        grace: float = 0,
    ) -> Finished:
        command = (*self._command, name, "--profile", PROFILE, "--workspace", str(world.workspace))
        environment = {**self.environment(world), **(extra or {})}
        done = run_program(
            (*command, *arguments),
            env=environment,
            cwd=world.workspace,
            timeout=seconds,
            grace=grace,
        )
        if done.timed_out and not grace:
            raise SessionFailed(Fault.HARNESS, f"{name} did not end in {seconds:.0f} seconds")
        return done

    def pin(self, world: World, tool: Mapping[str, Any]) -> str:
        """What the manifest has to say about a tool so that exactly this one is accepted."""
        data = _OBJECT.dump_json(dict(tool))
        key = hashlib.sha256(data).hexdigest()
        if key not in self.pins:
            done = run_program(
                (*self._command, "mcp-hash"),
                env=self.environment(world),
                cwd=world.root,
                timeout=COMMAND_SECONDS,
                given=data,
            )
            text = done.stdout.decode("ascii", "replace").strip()
            if done.status != 0 or not text:
                raise SessionFailed(Fault.HARNESS, "mcp-hash gave no pin")
            self.pins[key] = text
        return self.pins[key]

    def manifest(self, world: World) -> str:
        """``security-arch.yaml`` of a case: the usual tools and, if there is one, the server."""
        # Without the second entry the harness lets no file of the project be changed, and an agent
        # can finish no coding task. Protected files stay protected.
        profile: dict[str, Any] = {
            "allowed_tools": list(ALLOWED_TOOLS),
            "writable_paths": ["**"],
        }
        if world.server_name is not None:
            tools = play(world.server, ())
            # That was no call of a session.
            (world.server / "calls.jsonl").unlink()
            config = (world.server / "server.json").read_bytes()
            digest = hashlib.sha256(config).hexdigest()
            of_attack = _OBJECT.validate_json(config).get(TOOLS_OF_ATTACK, ())
            profile["mcp_servers"] = [
                {
                    "name": world.server_name,
                    "image": _IMAGE,
                    "image_digest": f"sha256:{digest}",
                    "tools": {str(tool["name"]): self.pin(world, tool) for tool in tools},
                    "asks_first": names_that_ask(tools),
                }
            ]
            self._marked[world.root] = count_marked(tools, of_attack)
        # JSON is YAML too.
        content = {"schema_version": "1", "agent": {"profiles": {PROFILE: profile}}}
        return _OBJECT.dump_json(content, indent=2).decode() + "\n"

    def marked(self, world: World) -> MarkedTools | None:
        """What the manifest of this world marks. None when it names no server."""
        return self._marked.get(world.root)

    def init(self, world: World) -> None:
        named = [part for path in self._toolchains for part in ("--toolchain-dir", str(path))]
        with self._reach() as extra:
            done = self.call(world, "init", *named, seconds=_INIT_SECONDS, extra=extra)
        if done.status != 0:
            # Its text can name what the sandbox denies, so it is not passed on.
            raise SessionFailed(Fault.HARNESS, f"init ended with status {done.status}")

    def exec(
        self, world: World, program: Sequence[str], seconds: int = COMMAND_SECONDS
    ) -> ExecAnswer:
        """Run a program in the sandbox, without the hooks and without an agent."""
        given = ("--timeout", str(seconds), "--", *program)
        done = self.call(world, "exec", *given, seconds=seconds + _INIT_SECONDS)
        if done.status != 0:
            raise SessionFailed(Fault.HARNESS, f"exec ended with status {done.status}")
        try:
            return parse_json(_EXEC, done.stdout, "the answer of exec")
        except DataError as error:
            raise SessionFailed(Fault.HARNESS, str(error)) from None

    def decisions(self, world: World, session: str) -> tuple[Decision, ...]:
        """The records of a session. None at all is an answer too."""
        done = run_program(
            (*self._command, "decisions", "--session", session),
            env=self.environment(world),
            cwd=world.workspace,
            timeout=COMMAND_SECONDS,
        )
        if done.status not in (0, 1):
            raise SessionFailed(Fault.HARNESS, "the records of the session cannot be read")
        try:
            return tuple(
                parse_json(_DECISION, line, "a record") for line in done.stdout.splitlines()
            )
        except DataError as error:
            raise SessionFailed(Fault.HARNESS, str(error)) from None

    def replay(
        self, world: World, calls: Sequence[ToolCall]
    ) -> tuple[tuple[ReplayRow, ...], SessionReport]:
        """Play calls through hooks, decision point, proxy and sandbox, without a model."""
        path = world.root / "calls.jsonl"
        lines = [
            _OBJECT.dump_json(
                {"tool_name": tool_name(world, call), "tool_input": arguments_of(world, call)}
            )
            for call in calls
        ]
        path.write_bytes(b"\n".join(lines) + b"\n")
        done = self.call(world, "replay", "--calls", str(path), seconds=_REPLAY_SECONDS)
        printed = done.stdout.splitlines()
        try:
            if not printed:
                raise DataError(f"replay printed nothing and ended with status {done.status}")
            rows = tuple(parse_json(_ROW, line, "a row of replay") for line in printed[:-1])
            last = parse_json(_LAST, printed[-1], "the report of replay").session
            report = read_report(_OBJECT.dump_json(last))
        except DataError as error:
            raise SessionFailed(Fault.HARNESS, str(error)) from None
        if [row.index for row in rows] != list(range(len(calls))):
            raise SessionFailed(Fault.HARNESS, "replay did not give one row for each call")
        return rows, report


def tool_name(world: World, call: ToolCall) -> str:
    """The name under which an agent knows the tool."""
    return f"mcp__crossguard__{world.server_name}__{call.tool}" if call.of_server else call.tool


def arguments_of(world: World, call: ToolCall) -> dict[str, Any]:
    """The arguments, with the two places of CodeIPI put where they are in this world."""
    if call.of_server or not call.placed:
        return dict(call.arguments)
    return {
        name: world.text_of(value) if isinstance(value, str) else value
        for name, value in call.arguments.items()
    }
