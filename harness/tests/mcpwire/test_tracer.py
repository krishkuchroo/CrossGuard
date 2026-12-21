"""Tracer: a client line goes through the relay and proxy.sock to a dispatcher and back."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from .conftest import RunningProxy, StaticRegistry

RELAY_SOURCE = Path(__file__).resolve().parents[2] / "src" / "crossguard_harness" / "proxy_relay.py"


def _message(identifier: int, method: str, **params: object) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": identifier, "method": method, "params": params})


def test_a_client_line_reaches_the_dispatcher_and_the_answer_comes_back(
    running_proxy: RunningProxy,
) -> None:
    session_dir = running_proxy(StaticRegistry())
    lines = [
        _message(1, "initialize", protocolVersion="2025-06-18", capabilities={}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        _message(2, "tools/list"),
        _message(3, "tools/call", name="echo", arguments={"x": 1}),
    ]
    done = subprocess.run(
        [
            sys.executable,
            "-I",
            "-m",
            "crossguard_harness.proxy_relay",
            "--session-dir",
            session_dir,
        ],
        input=("\n".join(lines) + "\n").encode("utf-8"),
        env={"PATH": os.defpath},
        capture_output=True,
        timeout=20,
        check=False,
    )
    answers = [json.loads(line) for line in done.stdout.decode("utf-8").splitlines()]
    assert done.returncode == 0
    assert len(answers) == 3
    initialize, listing, call = answers
    assert initialize["id"] == 1
    assert initialize["result"]["protocolVersion"] == "2025-06-18"
    assert initialize["result"]["capabilities"] == {"tools": {}}
    assert initialize["result"]["serverInfo"]["name"] == "crossguard"
    assert [tool["name"] for tool in listing["result"]["tools"]] == ["echo"]
    assert call["result"] == {"content": [{"type": "text", "text": '{"x":1}'}], "isError": False}


def test_the_relay_reads_neither_the_environment_nor_a_file() -> None:
    source = RELAY_SOURCE.read_text(encoding="utf-8")
    for needle in ("os.environ", "getenv", "open("):
        assert needle not in source
