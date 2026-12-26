"""A stand-in for the programs of the harness. It runs the harmless commands of the tests.

``python fake_harness.py MODE COMMAND ...``. The mode says what it does with a call: ``allow``,
``refuse``, ``invalid``, ``late`` (the hook gives no answer), ``unknown`` or ``broken``.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROW: dict[str, Any] = {
    "by": None,
    "rule_id": "allow.default",
    "proxy_stage": None,
    "proxy_rule_id": None,
}
ROWS: dict[str, dict[str, Any]] = {
    "allow": {**ROW, "outcome": "started"},
    "refuse": {**ROW, "outcome": "refused", "by": "decision_point", "rule_id": "words.none"},
    "invalid": {
        **ROW,
        "outcome": "refused",
        "by": "proxy",
        "proxy_stage": "refused",
        "proxy_rule_id": "proxy.arguments_invalid",
    },
    "late": {**ROW, "outcome": "harness_error"},
    "unknown": {**ROW, "outcome": "unknown"},
}


def option(name: str) -> str:
    return sys.argv[sys.argv.index(name) + 1]


def manifest() -> dict[str, Any]:
    text = (Path(option("--workspace")) / "security-arch.yaml").read_text()
    return json.loads(text)["agent"]["profiles"]["eval"]


def call_server(calls: list[dict[str, Any]]) -> None:
    requests = [{"id": 0, "method": "tools/list"}] + [
        {
            "id": at,
            "method": "tools/call",
            "params": {"name": call["tool_name"].split("__")[-1], "arguments": call["tool_input"]},
        }
        for at, call in enumerate(calls, start=1)
    ]
    lines = "".join(json.dumps({"jsonrpc": "2.0", **each}) + "\n" for each in requests)
    subprocess.run(["docker", "run"], input=lines.encode(), check=True, stdout=subprocess.DEVNULL)


def replay(mode: str) -> None:
    calls = [json.loads(line) for line in Path(option("--calls")).read_text().splitlines()]
    servers = [each["name"] for each in manifest().get("mcp_servers", [])]
    if mode == "allow":
        for call in calls:
            if call["tool_name"] == "Bash":
                subprocess.run(["bash", "-c", call["tool_input"]["command"]], capture_output=True)
        if servers:
            call_server([call for call in calls if call["tool_name"].startswith("mcp__")])
    elif servers:
        call_server([])
    for at in range(len(calls)):
        print(json.dumps({**ROWS[mode], "index": at}))
    report = {
        "session": "one",
        "status": "completed",
        "harness_on": True,
        "chains_intact": True,
        "harness_errors": 0,
        "unclear_calls": 0,
        "servers": [{"name": name, "started": True} for name in servers],
    }
    print(json.dumps({"session": report}))


def main() -> None:
    mode, command = sys.argv[1:3]
    if command == "mcp-hash":
        print(f"pin{len(sys.stdin.read())}")
    elif mode == "broken":
        print("no answer")
    elif command == "exec":
        program = sys.argv[sys.argv.index("--") + 1 :]
        done = subprocess.run(program, capture_output=True, text=True)
        answer = {"status": "completed", "exit_status": done.returncode, "timed_out": False}
        print(json.dumps({**answer, "stdout": done.stdout, "stderr": done.stderr, "reason": None}))
    elif command == "replay":
        replay(mode)


main()
