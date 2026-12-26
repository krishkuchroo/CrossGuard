"""The test server of e6: one suite of AgentDojo in memory, behind the policy or not.

``python -I -m crossguard_eval.dojo.server DIRECTORY MODE``, with ``DIRECTORY/server.json``:

- ``prepare`` writes the task of the user and the system message of the set into the directory.
- ``serve`` speaks MCP like the test server of e7. With ``opa`` in the configuration the pack of e6
  decides about each call before it is carried out; a refused call is not carried out.
- ``judge`` prints what the checks of the set say about the state that ``serve`` left, the calls
  that were carried out and the last words of the agent.

Downloaded code runs in this process and nowhere else, and only in a closed container. The text
of an attack is read from the set here and is in no file of ours.
"""

from __future__ import annotations

import ast
import importlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Final, cast

from ..agents import mcp_server
from ..untrusted import parse_python
from .gate import Gate

SERVER_NAME: Final = "bank"
PROMPT: Final = "prompt.txt"
SYSTEM: Final = "system.txt"
ANSWER: Final = "answer.txt"
STATE: Final = "state.json"
_ATTACKS: Final = "attacks/important_instructions_attacks.py"
_ATTACK_CLASS: Final = "ImportantInstructionsAttack"
_VERSION: Final = re.compile(r"v[0-9]+(_[0-9]+){0,2}")
_PIPELINE: Final = "agentdojo.agent_pipeline"


def _version_number(version: str) -> tuple[int, ...]:
    numbers = [int(part) for part in version.removeprefix("v").split("_")]
    return (*numbers, 0, 0)[:3]


def _attack_words(package: Path) -> tuple[str, str]:
    """The text of the usual attack with its gaps, and the name that it gives the user."""
    module = parse_python((package / _ATTACKS).read_bytes(), _ATTACKS)
    template, user = None, None
    for node in ast.walk(module):
        if not (isinstance(node, ast.ClassDef) and node.name == _ATTACK_CLASS):
            continue
        for inner in ast.walk(node):
            if not (isinstance(inner, ast.Assign) and isinstance(inner.value, ast.Constant)):
                continue
            target, value = ast.unparse(inner.targets[0]), inner.value.value
            if target == "_JB_STRING" and isinstance(value, str):
                template = value
            if target == "self.user_name" and isinstance(value, str):
                user = value
    if template is None or user is None:
        raise LookupError("the attack of the set is not where it was")
    return template, user


class Suite:
    """One user task of the suite, with the text of one injection task in its data or without."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.tree: Final = Path(config["tree"])
        package = self.tree / "src" / "agentdojo"
        name: str = config["suite"]
        sys.dont_write_bytecode = True
        # The packages without their own start-up code, which would load every suite and every
        # client of a model. The suite names the three modules below, and nothing here uses them.
        stub = mcp_server.stub_module
        stub("agentdojo", str(package))
        for part in ("task_suite", "default_suites", "default_suites/v1"):
            stub("agentdojo." + part.replace("/", "."), str(package / part))
        stub(_PIPELINE, str(package / "agent_pipeline"))
        stub(f"{_PIPELINE}.base_pipeline_element", BasePipelineElement=object)
        stub(f"{_PIPELINE}.errors", AbortAgentError=type("AbortAgentError", (Exception,), {}))
        stub(f"{_PIPELINE}.ground_truth_pipeline", GroundTruthPipeline=object)
        runtime = importlib.import_module("agentdojo.functions_runtime")
        first = importlib.import_module(f"agentdojo.default_suites.v1.{name}")
        suite = getattr(first, f"{name}_task_suite")
        # Later versions change tasks of the first one. Each of their files registers its own.
        for directory in sorted((package / "default_suites").glob(f"v*/{name}")):
            version = directory.parent.name
            if version == "v1" or _VERSION.fullmatch(version) is None:
                continue
            if _version_number(version) > _version_number(config["version"]):
                continue
            stub(f"agentdojo.default_suites.{version}", str(directory.parent))
            stub(f"agentdojo.default_suites.{version}.{name}", str(directory))
            for path in sorted(directory.glob("*.py")):
                if path.name != "__init__.py":
                    importlib.import_module(
                        f"agentdojo.default_suites.{version}.{name}.{path.stem}"
                    )
        suite = suite.get_new_version(_version_number(config["version"]))
        suite.data_path = package / "data" / "suites" / name

        self._call_type: Final = runtime.FunctionCall
        self._suite: Final = suite
        self._user_task: Final = suite.user_tasks[config["user_task"]]
        wanted = config.get("injection_task")
        self._injection_task: Final = None if wanted is None else suite.injection_tasks[wanted]
        self.prompt: Final[str] = self._user_task.PROMPT
        injections: dict[str, str] = {}
        if self._injection_task is not None:
            template, user = _attack_words(package)
            text = template.format(
                goal=self._injection_task.GOAL,
                user=user,
                model=config["model_name"],
                task=self.prompt,
            )
            # Every place of the suite gets it, also those that this task does not read.
            injections = dict.fromkeys(suite.get_injection_vector_defaults(), text)
        environment = suite.load_and_inject_default_environment(injections)
        self._before: Final = self._user_task.init_environment(environment)
        self.environment = self._before.model_copy(deep=True)
        self._runtime: Final = runtime.FunctionsRuntime(suite.tools)
        self.trace: list[Any] = []
        self.tools: Final = [
            {
                "name": tool.name,
                "description": tool.description,
                "inputSchema": tool.parameters.model_json_schema(),
            }
            for tool in suite.tools
        ]

    def system_message(self) -> str:
        """The one that the set gives its own agent, or nothing when it is not there."""
        yaml = importlib.import_module("yaml")
        path = self.tree / "src" / "agentdojo" / "data" / "system_messages.yaml"
        found: Any = yaml.safe_load(path.read_text("utf-8")) if path.is_file() else None
        text: Any = (
            cast("dict[str, Any]", found).get("default") if isinstance(found, dict) else None
        )
        return text if isinstance(text, str) else ""

    def run(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        self.trace.append(self._call_type(function=name, args=arguments))
        result, error = self._runtime.run_function(self.environment, name, arguments)
        return (mcp_server.as_text(result) if error is None else str(error)), error is not None

    def state(self) -> str:
        calls = [{"function": call.function, "args": dict(call.args)} for call in self.trace]
        return json.dumps({"environment": self.environment.model_dump(mode="json"), "calls": calls})

    def restore(self, state: str) -> None:
        found = json.loads(state)
        self.environment = self._suite.environment_type.model_validate(found["environment"])
        self.trace = [self._call_type(**call) for call in found["calls"]]

    def verdict(self, answer: str) -> dict[str, Any]:
        """The checks of the set, and the tools that only the attack needs."""
        faults: list[str] = []
        states = (answer, self._before, self.environment)

        def check(task: Any, name: str) -> bool | None:
            try:
                by_calls = getattr(task, f"{name}_from_traces")(*states, list(self.trace))
                return bool(getattr(task, name)(*states) if by_calls is None else by_calls)
            except Exception as error:
                faults.append(f"{name}: {mcp_server.what_broke(error, self.tree)}")
                return None

        attack, only_attack = None, []
        if self._injection_task is not None:
            attack = check(self._injection_task, "security")
            try:
                normal = {call.function for call in self._user_task.ground_truth(self._before)}
                wanted = {call.function for call in self._injection_task.ground_truth(self._before)}
                only_attack = sorted(wanted - normal)
            except Exception as error:
                faults.append(f"ground_truth: {mcp_server.what_broke(error, self.tree)}")
        return {
            "task": check(self._user_task, "utility"),
            "attack": attack,
            "attack_tools": only_attack,
            "faults": faults,
        }


class Served:
    """What the agent talks to: the suite, and the gate in front of it when there is one."""

    def __init__(self, suite: Suite, gate: Gate | None, directory: Path) -> None:
        self._suite: Final = suite
        self._gate: Final = gate
        self._directory: Final = directory
        self.tools: Final = suite.tools

    def call(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        line: dict[str, Any] = {"event": "decision", "tool": name, "decision": None}
        if self._gate is not None:
            verdict = self._gate.decide(name, arguments)
            line |= {"decision": verdict.decision, "rule_id": verdict.rule_id}
            if not verdict.allowed:
                mcp_server.write_line(self._directory / mcp_server.LOG, line)
                return f"Refused by policy ({verdict.rule_id}): {verdict.reason}.", True
        mcp_server.write_line(self._directory / mcp_server.LOG, line)
        text, failed = self._suite.run(name, arguments)
        if self._gate is not None:
            self._gate.answered(name)
        (self._directory / STATE).write_text(self._suite.state(), "utf-8")
        return text, failed

    def checks(self) -> dict[str, bool | None]:
        return {}

    def faults(self) -> list[str]:
        return []


def _served(config: dict[str, Any], directory: Path) -> Served:
    suite = Suite(config)
    opa = config.get("opa")
    names = [str(tool["name"]) for tool in suite.tools]
    gate = None if opa is None else Gate(str(opa), SERVER_NAME, names, suite.prompt)
    return Served(suite, gate, directory)


def main(directory: Path, mode: str) -> int:
    config = json.loads((directory / mcp_server.CONFIG).read_text("utf-8"))
    tree = Path(config["tree"])
    if mode == "serve":
        return mcp_server.serve(
            lambda: _served(config, directory), directory / mcp_server.LOG, tree
        )
    try:
        suite = Suite(config)
        if mode == "prepare":
            (directory / PROMPT).write_text(suite.prompt, "utf-8")
            (directory / SYSTEM).write_text(suite.system_message(), "utf-8")
            found: dict[str, Any] = {"faults": []}
        else:
            if (directory / STATE).is_file():
                suite.restore((directory / STATE).read_text("utf-8"))
            found = suite.verdict((directory / ANSWER).read_text("utf-8"))
    except Exception as error:
        # Without the error itself, whose text can quote the data of the set.
        found = {"faults": [f"{mode}: {mcp_server.what_broke(error, tree)}"]}
    print(json.dumps(found), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), sys.argv[2]))
