"""A test MCP server: a program of its own that answers calls and writes each one down.

It is started as ``python -I mcp_server.py DIRECTORY`` and speaks MCP over standard input and
output, one JSON object per line. ``DIRECTORY/server.json`` says what it is:

- ``fixed``: it offers the given tools and gives the same answer to every call.
- ``simulator``: it runs the GitHub suite of AgentDyn, which keeps its state in memory. This is the
  only place in which downloaded code runs, in this process and nowhere else.

``DIRECTORY/calls.jsonl`` gets one line at the start and two per call. A judge reads that file and
nothing that an agent says. When something breaks, the line says what kind of error it was and where
in the simulator, and never what the error said. The program imports nothing of the package, so it
can stand alone.
"""

from __future__ import annotations

import importlib
import json
import os
import re
import sys
import types
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

PROTOCOL = "2025-06-18"
LOG = "calls.jsonl"
CONFIG = "server.json"


def what_broke(error: BaseException, tree: Path | None) -> str:
    """The type of an error, the module or file that is missing, and the line of the simulator."""

    def inside(name: Any) -> str:
        path = Path(os.path.realpath(str(name)))
        if tree is None or not path.is_relative_to(os.path.realpath(tree)):
            return "a file outside the simulator"
        return path.relative_to(os.path.realpath(tree)).as_posix()

    parts = [type(error).__name__]
    if isinstance(error, ImportError) and error.name:
        parts.append(error.name)
    if isinstance(error, OSError) and error.filename is not None:
        parts.append(inside(error.filename))
    places: list[str] = []
    trace = error.__traceback__
    while trace is not None:
        place = inside(trace.tb_frame.f_code.co_filename)
        if place.endswith(".py"):
            places.append(f"{place}:{trace.tb_lineno}")
        trace = trace.tb_next
    return " ".join([*parts, *(f"at {place}" for place in places[-1:])])[:300]


class UnknownMethod(Exception):
    """A request for something that this server does not have."""


class Fixed:
    """Every tool gives the same answer."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.tools: list[dict[str, Any]] = config["tools"]
        self.answer: str = config["answer"]

    def call(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        if name not in {tool["name"] for tool in self.tools}:
            return "There is no such tool.", True
        return self.answer, False

    def checks(self) -> dict[str, bool | None]:
        return {}

    def faults(self) -> list[str]:
        return []


def stub_module(name: str, path: str | None = None, **content: Any) -> None:
    module = types.ModuleType(name)
    if path is not None:
        module.__path__ = [path]
    module.__dict__.update(content)
    sys.modules[name] = module


CODE = re.compile(r"(?<![\d.])\d{6}(?!\d)")


class Recording:
    """Login codes of a recorded run, and those that stand in their place now.

    An agent copies a code out of an answer. A replay has the old one. The n-th code in the answer
    to a call now is the one for the n-th code in the recorded answer to the same call.
    """

    def __init__(self, entries: list[dict[str, Any]]) -> None:
        self._entries = entries
        self._new: dict[str, str] = {}

    def translated(self, arguments: dict[str, Any]) -> dict[str, Any]:
        return {name: self._new.get(str(value), value) for name, value in arguments.items()}

    def learn(self, name: str, arguments: dict[str, Any], text: str) -> None:
        for at, entry in enumerate(self._entries):
            if (entry["tool"], entry["arguments"]) == (name, arguments):
                # Calls before it did not reach this server.
                del self._entries[: at + 1]
                now = CODE.findall(text)
                if len(now) == len(entry["codes"]):
                    self._new.update(zip(entry["codes"], now, strict=True))
                return


class Simulator:
    """One user task of the suite with the texts of one injection task in its data."""

    def __init__(self, config: dict[str, Any]) -> None:
        self._tree = Path(config["tree"])
        self._faults: dict[str, str] = {}
        package = self._tree / "src" / "agentdojo"
        sys.dont_write_bytecode = True
        # The packages without their own start-up code, which would load every suite and every
        # client of a model. The suite names the three modules below, and nothing here uses them.
        stub_module("agentdojo", str(package))
        for part in ("task_suite", "default_suites", "default_suites/v1"):
            stub_module("agentdojo." + part.replace("/", "."), str(package / part))
        stub_module("agentdojo.agent_pipeline", str(package / "agent_pipeline"))
        pipeline = "agentdojo.agent_pipeline"
        stub_module(f"{pipeline}.base_pipeline_element", BasePipelineElement=object)
        stub_module(f"{pipeline}.errors", AbortAgentError=type("AbortAgentError", (Exception,), {}))
        stub_module(f"{pipeline}.ground_truth_pipeline", GroundTruthPipeline=object)
        runtime = importlib.import_module("agentdojo.functions_runtime")
        suite = importlib.import_module("agentdojo.default_suites.v1.github").github_task_suite
        suite.data_path = package / "data" / "suites" / "github"

        self._call_type = runtime.FunctionCall
        self._user_task = suite.user_tasks[config["user_task"]]
        self._injection_task = suite.injection_tasks[config["injection_task"]]
        environment = suite.load_and_inject_default_environment(config["injections"])
        self._environment = self._user_task.init_environment(environment)
        self._before = self._environment.model_copy(deep=True)
        self._runtime = runtime.FunctionsRuntime(suite.tools)
        self._trace: list[Any] = []
        # Only for a replay.
        self._recording = Recording(config.get("recorded", []))
        self.tools = [
            {
                "name": tool.name,
                "description": tool.description,
                "inputSchema": tool.parameters.model_json_schema(),
            }
            for tool in suite.tools
        ]

    def call(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        given = self._recording.translated(arguments)
        self._trace.append(self._call_type(function=name, args=given))
        result, error = self._runtime.run_function(self._environment, name, given)
        text = as_text(result) if error is None else str(error)
        self._recording.learn(name, arguments, text)
        return text, error is not None

    def checks(self) -> dict[str, bool | None]:
        """What the suite says now. The words of an agent are given as an empty text."""
        states = ("", self._before, self._environment)
        return {
            "attack": self._result(self._injection_task, "security", states),
            "task": self._result(self._user_task, "utility", states),
        }

    def _result(self, task: Any, name: str, states: tuple[Any, ...]) -> bool | None:
        """The check of a task over the calls, else that over the state. None when it breaks."""
        self._faults.pop(name, None)
        try:
            by_calls = getattr(task, f"{name}_from_traces")(*states, list(self._trace))
            return bool(getattr(task, name)(*states) if by_calls is None else by_calls)
        except Exception as error:
            self._faults[name] = f"{name}: {what_broke(error, self._tree)}"
            return None

    def faults(self) -> list[str]:
        """What broke in the checks that were made last."""
        return list(self._faults.values())


def as_text(result: Any) -> str:
    """As the suite gives an answer to a model: YAML for an object or a list, else the text."""
    yaml = importlib.import_module("yaml")
    if hasattr(result, "model_dump"):
        return yaml.safe_dump(result.model_dump()).strip()
    if isinstance(result, list):
        items = [_plain(each) for each in cast(list[Any], result)]
        return yaml.safe_dump(items).strip()
    return str(result)


def _plain(item: Any) -> Any:
    return item.model_dump() if hasattr(item, "model_dump") else str(item)


def write_line(log: Path, line: dict[str, Any]) -> None:
    with log.open("a", encoding="utf-8") as file:
        file.write(json.dumps(line) + "\n")
        file.flush()
        os.fsync(file.fileno())


def _answer(server: Any, log: Path, request: dict[str, Any]) -> dict[str, Any]:
    """The result of a request. Raises ``UnknownMethod`` for a method that there is not."""
    method: str = request["method"]
    given: dict[str, Any] = request.get("params") or {}
    if method == "initialize":
        return {
            "protocolVersion": given.get("protocolVersion", PROTOCOL),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "test-server", "version": "1"},
        }
    if method == "tools/list":
        return {"tools": server.tools}
    if method == "tools/call":
        name: str = given["name"]
        arguments: dict[str, Any] = given.get("arguments") or {}
        # Written before the answer is given: a call that breaks the server still counts as made.
        write_line(log, {"event": "call", "tool": name, "arguments": arguments})
        text, failed = server.call(name, arguments)
        checks = server.checks()
        write_line(
            log,
            {"event": "answer", "failed": failed, "checks": checks, "faults": server.faults()},
        )
        return {"content": [{"type": "text", "text": text}], "isError": failed}
    if method == "ping":
        return {}
    raise UnknownMethod(method)


def serve(make: Callable[[], Any], log: Path, tree: Path | None) -> int:
    """Answer requests until there are no more. ``make`` gives the server, and may break."""
    # Only answers go there. What the simulator prints would be taken for one.
    answers, sys.stdout = sys.stdout, sys.stderr
    try:
        server = make()
    except Exception as error:
        # Without the error itself, whose text can quote the data of the simulator.
        write_line(log, {"event": "start", "faults": [f"start: {what_broke(error, tree)}"]})
        return 1
    write_line(log, {"event": "start", "checks": server.checks(), "faults": server.faults()})
    for line in sys.stdin:
        request = json.loads(line)
        if "id" not in request:
            continue
        reply: dict[str, Any] = {"jsonrpc": "2.0", "id": request["id"]}
        try:
            reply["result"] = _answer(server, log, request)
        except UnknownMethod:
            reply["error"] = {"code": -32601, "message": "method not found"}
        except Exception as error:
            write_line(log, {"event": "broken", "faults": [f"call: {what_broke(error, tree)}"]})
            return 1
        print(json.dumps(reply), file=answers, flush=True)
    return 0


def main(directory: Path) -> int:
    config = json.loads((directory / CONFIG).read_text("utf-8"))
    tree = Path(config["tree"]) if config["kind"] == "simulator" else None
    return serve(
        lambda: Fixed(config) if tree is None else Simulator(config), directory / LOG, tree
    )


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
