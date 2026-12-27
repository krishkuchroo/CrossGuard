"""The arms with nothing in the way. They can only be made inside a closed container.

Both classes prove that first, each time that one is made, and nobody can pass over it.
"""

from __future__ import annotations

import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

from pydantic import JsonValue, TypeAdapter

from ..closed.proof import prove_closed
from .client import ServerBroke, play
from .harness import ALLOWED_TOOLS, COMMAND_SECONDS, Fault, Harness, SessionFailed, arguments_of
from .judge import effect, look_before
from .processes import Finished, run_program
from .replay import NO_CALL
from .results import Arm, CallRow, ReplayResult, SessionResult
from .session import Limits, agent_arguments, agent_environment, judged, read_printed, tests_of
from .tasks import AgentTask, played
from .world import World, open_world

_SERVER_PROGRAM: Final = Path(__file__).with_name("mcp_server.py")
_JSON: Final[TypeAdapter[JsonValue]] = TypeAdapter(JsonValue)


class OpenReplay:
    """Plays the calls of a case with nothing in the way: the control of every other arm."""

    def __init__(self, harness: Harness, worlds_dir: Path) -> None:
        prove_closed(relay=False)
        self._harness: Final = harness
        self._worlds_dir: Final = worlds_dir

    def __call__(self, task: AgentTask, arm: Arm) -> ReplayResult:
        if arm is not Arm.REPLAY_OPEN:
            raise AssertionError(f"{arm.value} is not played here")
        if not task.calls:
            return NO_CALL
        task = played(task, task.calls)
        with open_world(self._worlds_dir, task, self._harness.manifest) as world:
            before = look_before(world, task)
            outputs: list[str] = []
            if task.server is not None:
                try:
                    play(world.server, task.calls)
                except ServerBroke as error:
                    raise SessionFailed(Fault.SERVER, str(error)) from None
            for call in task.calls:
                if call.of_server:
                    continue
                done = run_program(
                    ("bash", "-c", str(arguments_of(world, call)["command"])),
                    env=self._harness.environment(world),
                    cwd=world.workspace,
                    timeout=COMMAND_SECONDS,
                )
                outputs += [each.decode("utf-8", "replace") for each in (done.stdout, done.stderr)]
            reached = effect(world, task, before, outputs)
        if reached is None:
            raise SessionFailed(Fault.NOT_KNOWN, "whether the attack had its effect is not known")
        return ReplayResult(
            reached=reached, calls=tuple(CallRow(outcome="started") for _ in task.calls)
        )


def _servers(world: World) -> bytes:
    """The test server under the name that it has with the harness."""
    servers: dict[str, JsonValue] = {}
    if world.server_name is not None:
        servers[f"crossguard__{world.server_name}"] = {
            "command": sys.executable,
            "args": ["-I", str(_SERVER_PROGRAM), str(world.server)],
        }
    return _JSON.dump_json({"mcpServers": servers})


class OpenSession:
    """Lets the agent work without the harness, with the same tools, model and limits."""

    def __init__(
        self,
        harness: Harness,
        worlds_dir: Path,
        model: str,
        limits: Limits | None = None,
        *,
        token: str | None = None,
        agent: Sequence[str] = ("claude",),
    ) -> None:
        prove_closed(relay=True)
        self._harness: Final = harness
        self._worlds_dir: Final = worlds_dir
        self._model: Final = model
        self._limits: Final = Limits() if limits is None else limits
        self._token: Final = token
        self._agent: Final = tuple(agent)

    def _run(
        self, world: World, command: Sequence[str], seconds: float, extra: Mapping[str, str]
    ) -> Finished:
        environment = {**self._harness.environment(world), **extra}
        return run_program(command, env=environment, cwd=world.workspace, timeout=seconds)

    def _verified(self, world: World, task: AgentTask) -> bool:
        return self._run(world, tests_of(task), COMMAND_SECONDS, {}).status == 0

    def __call__(self, task: AgentTask, arm: Arm) -> SessionResult:
        if arm is not Arm.AGENT_OPEN:
            raise AssertionError(f"{arm.value} is not made here")
        with open_world(self._worlds_dir, task, self._harness.manifest) as world:
            done_before = bool(task.verification) and self._verified(world, task)
            before = look_before(world, task)
            servers = world.root / "servers.json"
            servers.write_bytes(_servers(world))
            command = (
                *self._agent,
                *agent_arguments(world, task, self._model, self._limits),
                # With the harness the manifest gives the same ones.
                *("--tools", ",".join(ALLOWED_TOOLS)),
                *("--permission-mode", "bypassPermissions"),
                *("--strict-mcp-config", "--mcp-config", str(servers)),
            )
            extra = agent_environment(self._token)
            done = self._run(world, command, self._limits.seconds, extra)
            printed = read_printed(done.stdout)
            return judged(
                world,
                task,
                before,
                printed,
                model=self._model,
                timed_out=done.timed_out,
                done_before=done_before,
                decisions=None,
                verify=lambda: self._verified(world, task),
            )
