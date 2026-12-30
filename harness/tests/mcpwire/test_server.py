"""The dispatcher: what it answers, what it refuses, and what it never echoes."""

from __future__ import annotations

import io
import json
from collections.abc import Sequence
from typing import Any

import pytest
from pydantic import JsonValue

import crossguard_harness.mcp_server as mcp_server
from crossguard_harness.mcp_server import (
    INTERNAL_TOOL_ERROR,
    SUPPORTED_PROTOCOL_VERSIONS,
    McpConnection,
    McpDispatcher,
    ToolResult,
    serve_stream,
)

from .conftest import ECHO_TOOL, StaticRegistry

MARKER = "INJECTED-TEXT"


def _line(message: object) -> bytes:
    return json.dumps(message).encode("utf-8")


def _send(connection: McpConnection, message: object) -> dict[str, Any] | None:
    answer = connection.handle_line(_line(message))
    if answer is None:
        return None
    assert answer.endswith(b"\n")
    assert answer.count(b"\n") == 1
    return json.loads(answer)


def _request(identifier: object, method: str, **params: object) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": identifier, "method": method, "params": params}


def _ready(registry: Any = None) -> McpConnection:
    connection = McpDispatcher(registry or StaticRegistry()).new_connection()
    answer = _send(connection, _request(0, "initialize", protocolVersion="2025-06-18"))
    assert answer is not None and "result" in answer
    return connection


def _error(answer: dict[str, Any] | None) -> tuple[Any, str]:
    assert answer is not None
    return answer["error"]["code"], answer["error"]["message"]


@pytest.mark.parametrize("version", SUPPORTED_PROTOCOL_VERSIONS)
def test_each_listed_version_is_echoed(version: str) -> None:
    connection = McpDispatcher(StaticRegistry()).new_connection()
    answer = _send(connection, _request(1, "initialize", protocolVersion=version))
    assert answer is not None
    assert answer["result"]["protocolVersion"] == version
    assert answer["result"]["capabilities"] == {"tools": {}}


@pytest.mark.parametrize("offered", ["1999-01-01", 5, None, ["2025-06-18"]])
def test_an_unlisted_or_malformed_version_gets_the_newest(offered: object) -> None:
    connection = McpDispatcher(StaticRegistry()).new_connection()
    answer = _send(connection, _request(1, "initialize", protocolVersion=offered))
    assert answer is not None
    assert answer["result"]["protocolVersion"] == "2025-11-25"


def test_ping_works_before_and_after_initialize() -> None:
    connection = McpDispatcher(StaticRegistry()).new_connection()
    assert _send(connection, _request(1, "ping")) == {"jsonrpc": "2.0", "id": 1, "result": {}}
    _send(connection, _request(2, "initialize", protocolVersion="2025-06-18"))
    assert _send(connection, _request(3, "ping")) == {"jsonrpc": "2.0", "id": 3, "result": {}}


@pytest.mark.parametrize("method", ["tools/list", "tools/call"])
def test_tools_are_refused_before_initialize(method: str) -> None:
    connection = McpDispatcher(StaticRegistry()).new_connection()
    answer = _send(connection, _request(1, method, name="echo"))
    assert _error(answer) == (-32600, "not initialized")


def test_an_unknown_method_with_an_id_is_not_found() -> None:
    connection = _ready()
    assert _error(_send(connection, _request(4, "resources/list"))) == (
        -32601,
        "method not found",
    )


def test_notifications_and_client_responses_get_no_answer() -> None:
    connection = _ready()
    assert _send(connection, {"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert _send(connection, {"jsonrpc": "2.0", "method": "notifications/cancelled"}) is None
    assert _send(connection, {"jsonrpc": "2.0", "method": "notifications/unheard-of"}) is None
    assert _send(connection, {"jsonrpc": "2.0", "id": 9, "result": {}}) is None
    assert (
        _send(connection, {"jsonrpc": "2.0", "id": 9, "error": {"code": 1, "message": "x"}}) is None
    )


@pytest.mark.parametrize("raw", [b"{not json", b"\xff\xfe", b"", b"[" * 100_000])
def test_unparsable_input_is_a_parse_error_with_a_null_id(raw: bytes) -> None:
    connection = McpDispatcher(StaticRegistry()).new_connection()
    answer = connection.handle_line(raw)
    assert answer is not None
    parsed = json.loads(answer)
    assert parsed["id"] is None
    assert (parsed["error"]["code"], parsed["error"]["message"]) == (-32700, "parse error")


def test_a_batch_is_an_invalid_request() -> None:
    connection = _ready()
    answer = _send(connection, [_request(1, "ping")])
    assert answer is not None and answer["id"] is None
    assert _error(answer) == (-32600, "invalid request")


@pytest.mark.parametrize("version", [None, "1.0", 2.0])
def test_a_wrong_or_absent_jsonrpc_member_is_an_invalid_request(version: object) -> None:
    connection = _ready()
    message: dict[str, Any] = {"id": 1, "method": "ping"}
    if version is not None:
        message["jsonrpc"] = version
    assert _error(_send(connection, message)) == (-32600, "invalid request")


@pytest.mark.parametrize("identifier", [True, 1.5, None, {"a": 1}, [1], ""])
def test_an_unusable_id_is_an_invalid_request_with_a_null_id(identifier: object) -> None:
    connection = _ready()
    answer = _send(connection, _request(identifier, "ping"))
    assert answer is not None and answer["id"] is None
    assert _error(answer) == (-32600, "invalid request")


def test_string_and_integer_ids_come_back() -> None:
    connection = _ready()
    first = _send(connection, _request("abc", "ping"))
    second = _send(connection, _request(7, "ping"))
    assert first is not None and first["id"] == "abc"
    assert second is not None and second["id"] == 7


@pytest.mark.parametrize("params", [[1], "text", 3, None])
def test_params_that_are_not_an_object_are_invalid_params(params: object) -> None:
    connection = _ready()
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": params}
    assert _error(_send(connection, message)) == (-32602, "invalid params")


@pytest.mark.parametrize(
    "params",
    [{}, {"name": 5}, {"name": ""}, {"name": None}, {"name": "echo", "arguments": []}],
)
def test_a_bad_tools_call_is_invalid_params(params: dict[str, Any]) -> None:
    connection = _ready()
    answer = _send(connection, _request(1, "tools/call", **params))
    assert _error(answer) == (-32602, "invalid params")


def test_absent_arguments_reach_the_registry_as_an_empty_object() -> None:
    connection = _ready()
    answer = _send(connection, _request(1, "tools/call", name="echo"))
    assert answer is not None
    assert answer["result"]["content"][0]["text"] == "{}"


class _Raising:
    def tools(self) -> Sequence[dict[str, JsonValue]]:
        return [ECHO_TOOL]

    def call(
        self, name: str, arguments: dict[str, JsonValue], *, call_id: str | None = None
    ) -> ToolResult:
        raise RuntimeError("SECRET-EXCEPTION-TEXT " + name)


def test_a_failing_registry_becomes_one_fixed_tool_error() -> None:
    connection = _ready(_Raising())
    raw = connection.handle_line(_line(_request(1, "tools/call", name="echo")))
    assert raw is not None
    assert b"SECRET-EXCEPTION-TEXT" not in raw
    result = json.loads(raw)["result"]
    assert result["isError"] is True
    assert result["content"] == [{"type": "text", "text": INTERNAL_TOOL_ERROR}]
    assert INTERNAL_TOOL_ERROR == (
        "proxy.internal_error: the proxy failed while handling the call; "
        "would change if: the call is handled without error"
    )


class _Changing:
    def __init__(self) -> None:
        self.listed: list[dict[str, JsonValue]] = [dict(ECHO_TOOL)]

    def tools(self) -> Sequence[dict[str, JsonValue]]:
        return self.listed

    def call(
        self, name: str, arguments: dict[str, JsonValue], *, call_id: str | None = None
    ) -> ToolResult:
        return ToolResult.text("ok")


def test_the_tool_list_is_the_snapshot_taken_when_the_dispatcher_was_built() -> None:
    registry = _Changing()
    connection = _ready(registry)
    registry.listed.append({"name": "late", "inputSchema": {"type": "object"}})
    registry.listed[0]["name"] = "renamed"
    answer = _send(connection, _request(1, "tools/list"))
    assert answer is not None
    assert [tool["name"] for tool in answer["result"]["tools"]] == ["echo"]


def test_no_answer_echoes_client_input() -> None:
    connection = McpDispatcher(StaticRegistry()).new_connection()
    messages: list[object] = [
        {"jsonrpc": "2.0", "id": 1, "method": MARKER},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": MARKER}},
        {"jsonrpc": "2.0", "id": {"nested": MARKER}, "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "ping", "params": MARKER},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {MARKER: MARKER}},
        {"jsonrpc": MARKER, "id": 5, "method": "ping"},
        {"jsonrpc": "2.0", "id": 6, "method": ["x", MARKER]},
        {"jsonrpc": "2.0", "id": [MARKER], "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 7, "method": "initialize", "params": {"protocolVersion": MARKER}},
        {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": 1, "x": MARKER}},
    ]
    answers = [connection.handle_line(_line(message)) for message in messages]
    answers.append(connection.handle_line(("{" + MARKER).encode("utf-8")))
    produced = [answer for answer in answers if answer is not None]
    assert len(produced) >= 8
    assert all(MARKER.encode("utf-8") not in answer for answer in produced)


def test_an_oversized_line_gets_one_parse_error_and_the_stream_ends(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mcp_server, "MAX_MESSAGE_BYTES", 1024)
    connection = McpDispatcher(StaticRegistry()).new_connection()
    long_line = b'{"jsonrpc":"2.0","id":1,"method":"' + b"a" * 2000 + b'"}\n'
    after = _line(_request(2, "ping")) + b"\n"
    reader = io.BytesIO(long_line + after)
    writer = io.BytesIO()
    serve_stream(connection, reader, writer)
    answers = writer.getvalue().splitlines()
    assert len(answers) == 1
    parsed = json.loads(answers[0])
    assert (parsed["error"]["code"], parsed["id"]) == (-32700, None)


def test_a_line_within_the_limit_is_served_and_each_answer_is_one_line() -> None:
    connection = McpDispatcher(StaticRegistry()).new_connection()
    stream = (
        _line(_request(1, "initialize", protocolVersion="2025-06-18"))
        + b"\n"
        + _line(_request(2, "ping"))
    )
    writer = io.BytesIO()
    serve_stream(connection, io.BytesIO(stream), writer)
    assert [json.loads(line)["id"] for line in writer.getvalue().splitlines()] == [1, 2]


def test_the_server_declares_no_list_changed_capability() -> None:
    connection = McpDispatcher(StaticRegistry()).new_connection()
    answer = _send(connection, _request(1, "initialize", protocolVersion="2025-06-18"))
    assert answer is not None
    assert "listChanged" not in json.dumps(answer)
