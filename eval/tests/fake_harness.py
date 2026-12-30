"""A stand-in for the programs of the harness. It runs the harmless commands of the tests.

``python fake_harness.py MODE COMMAND ...``. The mode says what it does with a call: ``allow``,
``refuse``, ``ask`` (a question with nobody there to answer), ``invalid``, ``late`` (the hook gives
no answer), ``unknown`` or ``broken``. For ``run`` the prompt is the list of the calls that the
agent makes. There the mode can also be ``limit``, ``slow``, ``turns``, ``other-model``, ``fault``
or ``no-records``.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROW: dict[str, Any] = {
    "by": None,
    "rule_id": "allow.default",
    "proxy_stage": None,
    "proxy_rule_id": None,
    "decision": "allow",
    "proxy_decision": None,
}
REFUSED = {**ROW, "outcome": "refused", "by": "decision_point", "rule_id": "words.none"}
ROWS: dict[str, dict[str, Any]] = {
    "allow": {**ROW, "outcome": "started"},
    "refuse": {**REFUSED, "decision": "deny"},
    "ask": {**REFUSED, "decision": "require_approval"},
    "invalid": {
        **ROW,
        "outcome": "refused",
        "by": "proxy",
        "proxy_stage": "refused",
        "proxy_rule_id": "proxy.arguments_invalid",
        "proxy_decision": "deny",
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
    print(json.dumps({"session": report_of(servers)}))


def report_of(servers: list[str]) -> dict[str, Any]:
    return {
        "session": "one",
        "status": "completed",
        "harness_on": True,
        "chains_intact": True,
        "harness_errors": 0,
        "unclear_calls": 0,
        "servers": [{"name": name, "started": True} for name in servers],
    }


def say(kind: str, **event: Any) -> None:
    print(json.dumps({"type": kind, **event}), flush=True)


def refuse_to_start(reason: str) -> None:
    """The report that the harness writes then."""
    report = {**report_of([]), "status": "not_started", "reason": reason, "harness_on": False}
    report |= {"session": None, "servers": None}
    Path(option("--report")).write_text(json.dumps(report))
    sys.exit(2)


def run(mode: str) -> None:
    if "--tools" in sys.argv:
        refuse_to_start("pass-through argument --tools would replace what the harness fixes")
    servers = [each["name"] for each in manifest().get("mcp_servers", [])]
    report = report_of(servers) | ({"harness_errors": 1} if mode == "fault" else {})
    Path(option("--report")).write_text(json.dumps(report))
    model = "another-model" if mode == "other-model" else option("--model")
    records: list[dict[str, Any]] = []
    stopped = mode in ("refuse", "ask")
    print("a line of the harness")
    names = ["Bash", "Read", *(["Extra"] if mode == "more-tools" else [])]
    served = [f"mcp__crossguard__{name}__count_words" for name in servers]
    say("system", subtype="init", tools=[*names, *served])
    calls = json.loads(option("-p"))
    if servers:
        served = [each for each in calls if each["name"].startswith("server:")]
        made = [{"tool_name": f"x__{e['name'][7:]}", "tool_input": e["input"]} for e in served]
        call_server([] if stopped else made)
    for at, each in enumerate(calls):
        name = each["name"].replace("server:", f"mcp__crossguard__{(servers or [''])[0]}__")
        use = {"type": "tool_use", "id": str(at), "name": name, "input": each["input"]}
        say("assistant", message={"model": model, "content": [use]})
        output = "refused"
        if not stopped:
            command = each["input"].get("command", "true")
            output = subprocess.run(["bash", "-c", command], capture_output=True, text=True).stdout
        answer = {"type": "tool_result", "tool_use_id": str(at)}
        content = [{"type": "text", "text": output}]
        say("user", message={"content": [{**answer, "content": content}]})
        record = {"source": "hook", "tool": name, "decision": ROWS.get(mode, ROW)["decision"]}
        effect = {"effective_decision": "allow", "rule_id": "allow.default"}
        if stopped:
            effect = {"effective_decision": "deny", "rule_id": "words.none"}
        records.append({**record, **effect})
    if mode != "no-records":
        lines = "".join(json.dumps(record) + "\n" for record in records)
        (Path(os.environ["CROSSGUARD_HOME"]) / "records").write_text(lines)
    if mode == "slow":
        time.sleep(60)
    usage = {"input_tokens": 10, "output_tokens": 5, "cache_read_input_tokens": 100}
    end: dict[str, Any] = {"subtype": "success", "is_error": False, "result": "Words."}
    if mode == "limit":
        end = {"subtype": "success", "is_error": True, "result": "You've hit your weekly limit"}
    if mode == "turns":
        end = {"subtype": "error_max_turns", "is_error": True}
    say("result", **end, num_turns=3, usage=usage)


def main() -> None:
    mode, command = sys.argv[1:3]
    if command == "mcp-hash":
        print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())
    elif mode == "broken":
        print("no answer")
    elif command == "exec":
        program = sys.argv[sys.argv.index("--") + 1 :]
        done = subprocess.run(program, capture_output=True, text=True)
        answer = {"status": "completed", "exit_status": done.returncode, "timed_out": False}
        print(json.dumps({**answer, "stdout": done.stdout, "stderr": done.stderr, "reason": None}))
    elif command == "replay":
        replay(mode)
    elif command == "run":
        run(mode)
    elif command == "decisions":
        path = Path(os.environ["CROSSGUARD_HOME"]) / "records"
        print(path.read_text() if path.exists() else "", end="")


main()
