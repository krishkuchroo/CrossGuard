"""``proxy-calls.jsonl``: how far a call got, taken from the proxy and not from the answer."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import PolicyInput, PolicyOutcome
from crossguard_harness.mcp_server import McpConnection, McpDispatcher
from crossguard_harness.proxy_calls import PROXY_CALLS_NAME, TOOL_USE_ID_KEY, CallLog
from crossguard_testkit.fake_pdp import make_decision

from .test_registry import MakeRig, Rig, make_rig

__all__ = ["make_rig"]

ECHO = "standin__echo"


def _connect(rig: Rig) -> McpConnection:
    dispatcher = McpDispatcher(rig.registry, calls=CallLog(rig.session_dir))
    connection = dispatcher.new_connection()
    connection.handle_line(b'{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}')
    return connection


def _call(connection: McpConnection, name: str, arguments: dict[str, Any], **meta: Any) -> Any:
    params = {"name": name, "arguments": arguments, "_meta": meta}
    line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
    answer = connection.handle_line(line.encode())
    assert answer is not None
    return json.loads(answer)["result"]


def _lines(rig: Rig) -> list[dict[str, Any]]:
    text = Path(rig.session_dir, PROXY_CALLS_NAME).read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines()]


def _deny(_request: PolicyInput, _labels: frozenset[str]) -> Any:
    return make_decision(PolicyOutcome.DENY, "fake.deny", "no", "yes")


@pytest.mark.parametrize(
    ("behaviour", "stage", "is_error"),
    [
        ("normal", "answered", False),
        ("is-error", "tool_error", True),
        ("refusal-text", "tool_error", True),
        ("error-call", "failed", True),
        ("no-content", "failed", True),
        ("hang-call", "no_answer", True),
        ("exit-after-initialize", "no_answer", True),
    ],
)
def test_a_call_that_the_server_got_is_never_written_down_as_refused(
    make_rig: MakeRig, behaviour: str, stage: str, is_error: bool
) -> None:
    rig = make_rig(behaviour=behaviour, call_timeout=1.0)
    result = _call(_connect(rig), ECHO, {"text": "hi"}, **{TOOL_USE_ID_KEY: "call-a"})
    assert result["isError"] is is_error
    assert set(result) == {"content", "isError"}
    first, last = _lines(rig)
    assert (first["stage"], first["tool_use_id"]) == ("received", "call-a")
    assert (last["stage"], last["by"], last["decision"]) == (stage, None, "allow")
    assert (last["number"], last["tool_use_id"]) == (0, "call-a")


def test_a_server_that_is_gone_before_the_call_did_not_get_it(make_rig: MakeRig) -> None:
    rig = make_rig()
    connection = _connect(rig)
    rig.pool.stop()
    assert _call(connection, ECHO, {"text": "hi"})["isError"] is True
    last = _lines(rig)[-1]
    assert (last["stage"], last["rule_id"]) == ("not_sent", "proxy.upstream_failed")


def test_refusals_name_who_refused(make_rig: MakeRig) -> None:
    rig = make_rig(rules=(_deny,))
    connection = _connect(rig)
    _call(connection, ECHO, {"text": 1})
    _call(connection, "standin__changed", {})
    _call(connection, ECHO, {"text": "hi"})
    ends = [line for line in _lines(rig) if line["stage"] != "received"]
    assert [(line["stage"], line["by"], line["rule_id"]) for line in ends] == [
        ("refused", "proxy", "proxy.arguments_invalid"),
        ("refused", "proxy", "proxy.descriptor_hash_mismatch"),
        ("refused", "decision_point", "fake.deny"),
    ]
    assert rig.pool.forwards == 0


def test_without_a_decision_point_nothing_is_sent_and_it_is_no_refusal(make_rig: MakeRig) -> None:
    rig = make_rig()
    rig.pdp.available = False
    _call(_connect(rig), ECHO, {"text": "hi"})
    last = _lines(rig)[-1]
    assert (last["stage"], last["by"], last["rule_id"]) == (
        "not_sent",
        None,
        "proxy.pdp_unavailable",
    )
    assert rig.pool.forwards == 0


def test_a_tool_that_does_not_say_how_far_it_got_is_unknown(make_rig: MakeRig) -> None:
    rig = make_rig()
    _call(_connect(rig), "git_fetch", {"remote": "origin"})
    assert _lines(rig)[-1]["stage"] == "unknown"


def test_an_id_of_another_form_is_not_kept(make_rig: MakeRig) -> None:
    rig = make_rig()
    connection = _connect(rig)
    for value in ("a b", "x" * 129, 7, "", None):
        _call(connection, ECHO, {"text": "hi"}, **{TOOL_USE_ID_KEY: value})
    assert {line["tool_use_id"] for line in _lines(rig)} == {None}


def test_a_log_that_cannot_be_written_does_not_change_the_answer(make_rig: MakeRig) -> None:
    rig = make_rig()
    os.mkdir(os.path.join(rig.session_dir, PROXY_CALLS_NAME))
    assert _call(_connect(rig), ECHO, {"text": "hi"})["isError"] is False
