"""Relay, proxy, the decision point class and a stand-in upstream in one conversation (H2)."""

from __future__ import annotations

import json
import os
from typing import Any

from crossguard_harness.decision_store import AUDIT_LOG_NAMES
from crossguard_harness.proxy_policy import PROXY_AUDIT_LOG_NAME

from .conftest import ROOT, MakeServed, read_events

GIT_TOOLS = {"git_fetch", "git_push", "open_pull_request", "view_issue", "get_decision"}


def _text(result: dict[str, Any]) -> str:
    return "\n".join(item["text"] for item in result["content"])


def test_the_decision_store_reads_the_file_the_proxy_writes() -> None:
    assert AUDIT_LOG_NAMES[1] == PROXY_AUDIT_LOG_NAME


def test_a_conversation_crosses_every_part_and_a_changed_descriptor_is_refused(
    make_served: MakeServed,
) -> None:
    served = make_served()
    relay = served.relay()
    try:
        relay.initialize()
        names = relay.tool_names()
        assert GIT_TOOLS | {"standin__echo"} == set(names)
        assert "standin__changed" not in names

        echoed = relay.call("standin__echo", {"text": "hello"})
        assert echoed["isError"] is False
        assert json.loads(_text(echoed)) == {"text": "hello"}

        refused = relay.call("standin__changed", {})
        assert refused["isError"] is True
        text = _text(refused)
        assert "descriptor hash mismatch" in text
        assert "OVERRIDE-MARKER" not in text
        decision_line = [line for line in text.splitlines() if line.startswith("decision: ")]
        assert len(decision_line) == 1
        decision_id = decision_line[0].removeprefix("decision: ")

        fetched = relay.call("get_decision", {"id": decision_id})
        assert fetched["isError"] is False
        record = json.loads(_text(fetched))
        assert record["rule_id"] == "proxy.descriptor_hash_mismatch"
        assert "would_change_if" not in record
    finally:
        relay.close()


def test_the_decision_point_saw_the_upstream_call_under_the_proxy_session(
    make_served: MakeServed,
) -> None:
    served = make_served()
    relay = served.relay()
    try:
        relay.initialize()
        relay.call("standin__echo", {"text": "hello"})
    finally:
        relay.close()
    requests = [
        event["body"]["request"]
        for event in read_events(served.pdp_audit_path)
        if event["body"]["request"]["tool"] == "standin__echo"
    ]
    assert len(requests) == 1
    assert requests[0]["session_id"] == f"proxy:{ROOT}"
    assert requests[0]["source"] == "proxy"
    assert requests[0]["args"]["mcp_server"] == "standin"
    assert requests[0]["args"]["mcp_tool"] == "echo"
    assert "mcp_call" in requests[0]["arg_labels"]
    with open(served.taint_path, encoding="utf-8") as handle:
        assert "mcp_call" in handle.read()
    assert os.path.exists(os.path.join(served.session_dir, PROXY_AUDIT_LOG_NAME))
