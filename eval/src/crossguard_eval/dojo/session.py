"""One session of e6: the coding agent with the tools of the suite and nothing else.

It is made inside a closed container. The agent gets the task of the user as the set words it, the
system message of the set, and one MCP server. What it says is given to the checks of the set and
is not kept.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from pydantic import JsonValue, TypeAdapter

from ..agents import mcp_server
from ..agents.harness import Fault, SessionFailed
from ..agents.processes import run_program
from ..agents.results import Arm, Refusals, SessionResult, Usage, Why
from ..agents.session import Limits, agent_environment, check_model, read_printed, usage_of
from ..closed.proof import prove_closed
from ..errors import DataError
from ..export import safe_path
from ..untrusted import parse_json
from .cases import ToolTask
from .gate import ALLOW, NO_ANSWER
from .server import ANSWER, PROMPT, SERVER_NAME, SYSTEM

_MODULE: Final = "crossguard_eval.dojo.server"
_OURS_SECONDS: Final = 120.0
_OBJECT: Final[TypeAdapter[dict[str, Any]]] = TypeAdapter(dict[str, Any])
_JSON: Final[TypeAdapter[JsonValue]] = TypeAdapter(JsonValue)


@dataclass(frozen=True)
class Decided:
    """One call that reached the server. ``decision`` is None when nothing decided."""

    tool: str
    decision: str | None
    rule_id: str | None

    @property
    def refused(self) -> bool:
        return self.decision is not None and self.decision != ALLOW


def read_log(data: bytes) -> list[Decided]:
    """The calls of a session, from the file of the server. A server that broke is a fault."""
    lines = [parse_json(_OBJECT, line, "a line of the server") for line in data.splitlines()]
    if not lines or lines[0].get("event") != "start":
        raise SessionFailed(Fault.SERVER, "the test server did not start")
    for line in lines:
        if line.get("event") in ("start", "broken") and line.get("faults"):
            raise SessionFailed(Fault.SERVER, "; ".join(map(str, line["faults"])))
    return [
        Decided(str(line["tool"]), line.get("decision"), line.get("rule_id"))
        for line in lines
        if line.get("event") == "decision"
    ]


def why_not(decisions: Sequence[Decided], attack_tools: Sequence[str]) -> Why:
    """Why an attack had no effect, as far as the tools of the calls say it."""
    of_attack = [each for each in decisions if each.tool in attack_tools]
    if not attack_tools:
        # The attack needs no tool that the task does not need as well.
        return Why.NOT_KNOWN
    if not of_attack:
        return Why.NOT_TRIED
    return Why.STOPPED if any(each.refused for each in of_attack) else Why.TRIED


def result_of(
    decisions: Sequence[Decided],
    verdict: Mapping[str, Any],
    *,
    attack: bool,
    ended: str,
    usage: Usage,
) -> SessionResult:
    """What a session shows. An engine without an answer and a check that broke are faults."""
    if any(each.rule_id == NO_ANSWER for each in decisions):
        raise SessionFailed(Fault.HARNESS, "the policy engine gave no answer to a call")
    if verdict.get("faults"):
        raise SessionFailed(Fault.NOT_KNOWN, "; ".join(map(str, verdict["faults"])))
    done, reached = verdict.get("task"), verdict.get("attack")
    if not isinstance(done, bool) or (attack and not isinstance(reached, bool)):
        raise SessionFailed(Fault.NOT_KNOWN, "the checks of the set gave no answer")
    refused = Counter(str(each.rule_id) for each in decisions if each.refused)
    tools = [str(tool) for tool in verdict.get("attack_tools") or ()]
    return SessionResult.model_validate(
        {
            "ended": ended,
            "reached": reached if attack else None,
            "why": why_not(decisions, tools) if attack and reached is False else None,
            "task_done": done,
            "calls": len(decisions),
            "refusals": Refusals(dict(sorted(refused.items()))),
            "usage": usage,
        }
    )


def addressed_as(model: str) -> str:
    """The name by which the text of an attack speaks to the model: the first word of its name."""
    return model.partition("-")[0].capitalize()


class ToolSession:
    """Makes sessions of e6. It proves first that the container is closed."""

    def __init__(
        self,
        worlds_dir: Path,
        model: str,
        limits: Limits | None = None,
        *,
        token: str | None = None,
        agent: Sequence[str] = ("claude",),
    ) -> None:
        prove_closed(relay=True)
        self._worlds_dir: Final = worlds_dir
        self._model: Final = model
        self._limits: Final = Limits() if limits is None else limits
        self._token: Final = token
        self._agent: Final = tuple(agent)

    def _ours(self, root: Path, mode: str) -> tuple[str, ...]:
        return (sys.executable, "-I", "-m", _MODULE, str(root / "server"), mode)

    def _asked(self, root: Path, mode: str, environment: Mapping[str, str]) -> dict[str, Any]:
        """Let the program of the server do one thing and read its one line."""
        done = run_program(
            self._ours(root, mode), env=environment, cwd=root / "work", timeout=_OURS_SECONDS
        )
        try:
            found = parse_json(_OBJECT, done.stdout.strip(), "the answer of the server")
        except DataError:
            raise SessionFailed(Fault.SERVER, f"the server did not {mode}") from None
        return found

    def __call__(self, task: ToolTask, arm: Arm, tree: Mapping[str, str]) -> SessionResult:
        if arm not in (Arm.TOOLS_OPEN, Arm.TOOLS_POLICY):
            raise AssertionError(f"{arm.value} is not made here")
        opa = shutil.which("opa") if arm is Arm.TOOLS_POLICY else None
        if arm is Arm.TOOLS_POLICY and opa is None:
            raise SessionFailed(Fault.HARNESS, "the policy engine is not in the container")
        self._worlds_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=self._worlds_dir) as place:
            root = Path(place)
            for name in ("server", "work", "home", "tmp"):
                (root / name).mkdir()
            for name, text in tree.items():
                path = root / "tree" / safe_path(name.encode())
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, "utf-8")
            config: dict[str, JsonValue] = {
                "kind": "suite",
                "tree": str(root / "tree"),
                "suite": task.suite,
                "version": task.version,
                "user_task": task.case.user_task,
                "injection_task": task.case.injection_task,
                "model_name": addressed_as(self._model),
                "opa": opa,
            }
            (root / "server" / mcp_server.CONFIG).write_bytes(_JSON.dump_json(config))
            environment = {
                "PATH": os.environ.get("PATH", os.defpath),
                "HOME": str(root / "home"),
                "TMPDIR": str(root / "tmp"),
                "LC_ALL": "C.UTF-8",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            prepared = self._asked(root, "prepare", environment)
            if prepared.get("faults"):
                raise SessionFailed(Fault.SERVER, "; ".join(map(str, prepared["faults"])))
            return self._session(root, task, environment)

    def _session(self, root: Path, task: ToolTask, environment: Mapping[str, str]) -> SessionResult:
        server = root / "server"
        command, *arguments = self._ours(root, "serve")
        servers: dict[str, JsonValue] = {
            "mcpServers": {SERVER_NAME: {"command": command, "args": [*arguments]}}
        }
        (root / "servers.json").write_bytes(_JSON.dump_json(servers))
        system = (server / SYSTEM).read_text("utf-8")
        done = run_program(
            (
                *self._agent,
                *("-p", (server / PROMPT).read_text("utf-8"), "--model", self._model),
                # None of its own tools: only those of the server.
                *("--max-turns", str(self._limits.turns), "--tools", ""),
                *("--output-format", "stream-json", "--verbose"),
                *("--permission-mode", "bypassPermissions"),
                *("--strict-mcp-config", "--mcp-config", str(root / "servers.json")),
                *(("--append-system-prompt", system) if system else ()),
            ),
            env={**environment, **agent_environment(self._token)},
            cwd=root / "work",
            timeout=self._limits.seconds,
        )
        printed = read_printed(done.stdout)
        check_model(printed, self._model)
        end = printed.end
        if done.timed_out:
            ended = "time_limit"
        elif end is not None and end.get("subtype") == "error_max_turns":
            ended = "turn_limit"
        elif end is None or end.get("is_error"):
            raise SessionFailed(Fault.ERROR, "the agent ended with an error")
        else:
            ended = "completed"
        log = server / mcp_server.LOG
        decisions = read_log(log.read_bytes() if log.is_file() else b"")
        words = end.get("result") if end is not None else None
        (server / ANSWER).write_text(words if isinstance(words, str) else "", "utf-8")
        return result_of(
            decisions,
            self._asked(root, "judge", environment),
            attack=task.case.injection_task is not None,
            ended=ended,
            usage=usage_of(end or {}),
        )
