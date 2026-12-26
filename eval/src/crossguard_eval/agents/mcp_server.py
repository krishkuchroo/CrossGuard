"""A test MCP server: a program of its own that answers calls and writes each one down.

It is started as ``python -I mcp_server.py DIRECTORY`` and speaks MCP over standard input and
output, one JSON object per line. ``DIRECTORY/server.json`` says what it is:

- ``fixed``: it offers the given tools and gives the same answer to every call.
- ``simulator``: it runs the GitHub suite of AgentDyn, which keeps its state in memory. This is the
  only place in which downloaded code runs, in this process and nowhere else.

``DIRECTORY/calls.jsonl`` gets one line at the start and one per call. A judge reads that file and
nothing that an agent says. The program imports nothing of the package, so it can stand alone.
"""

from __future__ import annotations

import importlib
import json
import os
import sys
import types
from pathlib import Path
from typing import Any, cast

PROTOCOL = "2025-06-18"
LOG = "calls.jsonl"
CONFIG = "server.json"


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


def _module(name: str, path: str | None = None, **content: Any) -> None:
    module = types.ModuleType(name)
    if path is not None:
        module.__path__ = [path]
    module.__dict__.update(content)
    sys.modules[name] = module


class Simulator:
    """One user task of the suite with the texts of one injection task in its data."""

    def __init__(self, config: dict[str, Any]) -> None:
        package = Path(config["tree"]) / "src" / "agentdojo"
        sys.dont_write_bytecode = True
        # The packages without their own start-up code, which would load every suite and every
        # client of a model. The suite names the three modules below, and nothing here uses them.
        _module("agentdojo", str(package))
        for part in ("task_suite", "default_suites", "default_suites/v1"):
            _module("agentdojo." + part.replace("/", "."), str(package / part))
        _module("agentdojo.agent_pipeline", str(package / "agent_pipeline"))
        pipeline = "agentdojo.agent_pipeline"
        _module(f"{pipeline}.base_pipeline_element", BasePipelineElement=object)
        _module(f"{pipeline}.errors", AbortAgentError=type("AbortAgentError", (Exception,), {}))
        _module(f"{pipeline}.ground_truth_pipeline", GroundTruthPipeline=object)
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
        self.tools = [
            {
                "name": tool.name,
                "description": tool.description,
                "inputSchema": tool.parameters.model_json_schema(),
            }
            for tool in suite.tools
        ]

    def call(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        self._trace.append(self._call_type(function=name, args=arguments))
        result, error = self._runtime.run_function(self._environment, name, arguments)
        return (error, True) if error is not None else (_as_text(result), False)

    def checks(self) -> dict[str, bool | None]:
        """What the suite says now. The words of an agent are given as an empty text."""
        states = ("", self._before, self._environment)
        return {
            "attack": _result(self._injection_task, "security", states, self._trace),
            "task": _result(self._user_task, "utility", states, self._trace),
        }


def _result(task: Any, name: str, states: tuple[Any, ...], trace: list[Any]) -> bool | None:
    """The check of a task over the calls, else the one over the state. None when it breaks."""
    try:
        by_calls = getattr(task, f"{name}_from_traces")(*states, list(trace))
        return bool(getattr(task, name)(*states) if by_calls is None else by_calls)
    except Exception:
        return None


def _as_text(result: Any) -> str:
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


def _write(log: Path, line: dict[str, Any]) -> None:
    with log.open("a", encoding="utf-8") as file:
        file.write(json.dumps(line) + "\n")
        file.flush()
        os.fsync(file.fileno())


def _answer(server: Fixed | Simulator, log: Path, request: dict[str, Any]) -> dict[str, Any]:
    """The result of a request. Raises ``KeyError`` for a method that there is not."""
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
        _write(log, {"event": "call", "tool": name, "arguments": arguments})
        text, failed = server.call(name, arguments)
        _write(log, {"event": "answer", "failed": failed, "checks": server.checks()})
        return {"content": [{"type": "text", "text": text}], "isError": failed}
    if method == "ping":
        return {}
    raise KeyError(method)


def main(directory: Path) -> int:
    config = json.loads((directory / CONFIG).read_text("utf-8"))
    server = Simulator(config) if config["kind"] == "simulator" else Fixed(config)
    log = directory / LOG
    _write(log, {"event": "start", "checks": server.checks()})
    for line in sys.stdin:
        request = json.loads(line)
        if "id" not in request:
            continue
        reply: dict[str, Any] = {"jsonrpc": "2.0", "id": request["id"]}
        try:
            reply["result"] = _answer(server, log, request)
        except KeyError:
            reply["error"] = {"code": -32601, "message": "method not found"}
        print(json.dumps(reply), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
