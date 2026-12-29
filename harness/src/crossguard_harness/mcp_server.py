"""The proxy's wire: newline-delimited JSON-RPC 2.0 and the tools-only MCP server dispatch.

One message per line, UTF-8. ``McpDispatcher`` is built once from a ``ToolRegistry``: the tool
list it answers is a snapshot taken then and never changes (no ``listChanged``). Every error
the dispatcher writes is a fixed literal chosen by this code; nothing the client sent and no
exception text is placed in an answer.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import BinaryIO, Protocol, cast

from pydantic import JsonValue

from .proxy_calls import CallFact, CallLog, tool_use_id

JSONRPC_VERSION = "2.0"
MAX_MESSAGE_BYTES = 4 * 1024 * 1024
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)
SERVER_INFO: dict[str, JsonValue] = {"name": "crossguard", "version": "0.1.0"}

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

MESSAGE_PARSE_ERROR = "parse error"
MESSAGE_INVALID_REQUEST = "invalid request"
MESSAGE_NOT_INITIALIZED = "not initialized"
MESSAGE_METHOD_NOT_FOUND = "method not found"
MESSAGE_INVALID_PARAMS = "invalid params"
MESSAGE_INTERNAL_ERROR = "internal error"
INTERNAL_TOOL_ERROR = (
    "proxy.internal_error: the proxy failed while handling the call; "
    "would change if: the call is handled without error"
)

MAX_STRING_ID_CHARS = 256

RequestId = str | int


@dataclass(frozen=True)
class ToolResult:
    """What a tool call returns to the client."""

    content: tuple[dict[str, JsonValue], ...]
    is_error: bool
    fact: CallFact | None = None
    """How far the call got; written down, never sent to the client."""

    @classmethod
    def text(
        cls, value: str, *, is_error: bool = False, fact: CallFact | None = None
    ) -> ToolResult:
        return cls(content=({"type": "text", "text": value},), is_error=is_error, fact=fact)

    def to_json(self) -> dict[str, JsonValue]:
        items: list[JsonValue] = [dict(item) for item in self.content]
        return {"content": items, "isError": self.is_error}


class ToolRegistry(Protocol):
    def tools(self) -> Sequence[Mapping[str, JsonValue]]:
        """The tool objects to list; read once when the dispatcher is built."""
        ...

    def call(
        self, name: str, arguments: dict[str, JsonValue], *, call_id: str | None = None
    ) -> ToolResult:
        """Run one tool call. May raise; the dispatcher turns any exception into a fixed error.

        ``call_id`` is the agent's id of the call, the same that its hook saw.
        """
        ...


def _encode(message: dict[str, JsonValue]) -> bytes:
    return json.dumps(message).encode("utf-8") + b"\n"


def _error(request_id: RequestId | None, code: int, message: str) -> bytes:
    return _encode(
        {
            "jsonrpc": JSONRPC_VERSION,
            "id": request_id,
            "error": {"code": code, "message": message},
        }
    )


def _result(request_id: RequestId, result: dict[str, JsonValue]) -> bytes:
    return _encode({"jsonrpc": JSONRPC_VERSION, "id": request_id, "result": result})


def _valid_id(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, str) and 0 < len(value) <= MAX_STRING_ID_CHARS


class McpDispatcher:
    """Holds the tool snapshot; ``new_connection`` gives each client connection its own state."""

    def __init__(self, registry: ToolRegistry, *, calls: CallLog | None = None) -> None:
        self.registry = registry
        self.calls = calls
        # A deep copy through JSON: later changes to the registry's objects cannot reach it.
        self._tools: tuple[JsonValue, ...] = tuple(
            json.loads(json.dumps(dict(tool))) for tool in registry.tools()
        )

    def new_connection(self) -> McpConnection:
        return McpConnection(self)

    def tool_list(self) -> dict[str, JsonValue]:
        return {"tools": list(self._tools)}


class McpConnection:
    """One client's session: ``initialize`` must succeed before tools are listed or called."""

    def __init__(self, dispatcher: McpDispatcher) -> None:
        self._dispatcher = dispatcher
        self._initialized = False

    def handle_line(self, line: bytes) -> bytes | None:
        """One message line in; the answer line, or None when no answer is owed. Never raises."""
        try:
            return self._handle(line)
        except Exception:
            return _error(None, INTERNAL_ERROR, MESSAGE_INTERNAL_ERROR)

    def _handle(self, line: bytes) -> bytes | None:
        try:
            parsed: object = json.loads(line.decode("utf-8"))
        except (ValueError, RecursionError):
            return _error(None, PARSE_ERROR, MESSAGE_PARSE_ERROR)
        if not isinstance(parsed, dict):
            return _error(None, INVALID_REQUEST, MESSAGE_INVALID_REQUEST)
        message: dict[str, object] = {str(key): value for key, value in parsed.items()}  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
        if "method" not in message and ("result" in message or "error" in message):
            return None
        has_id = "id" in message
        request_id: RequestId | None = None
        if has_id:
            if not _valid_id(message["id"]):
                return _error(None, INVALID_REQUEST, MESSAGE_INVALID_REQUEST)
            request_id = message["id"]  # pyright: ignore[reportAssignmentType]
        method = message.get("method")
        if message.get("jsonrpc") != JSONRPC_VERSION or not isinstance(method, str):
            return _error(request_id, INVALID_REQUEST, MESSAGE_INVALID_REQUEST)
        params = message.get("params")
        if "params" in message and not isinstance(params, dict):
            return _error(request_id, INVALID_PARAMS, MESSAGE_INVALID_PARAMS) if has_id else None
        params_object: dict[str, object] = (
            {str(key): value for key, value in params.items()}  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
            if isinstance(params, dict)
            else {}
        )
        if request_id is None:
            return None
        return self._request(request_id, method, params_object)

    def _request(self, request_id: RequestId, method: str, params: dict[str, object]) -> bytes:
        if method == "ping":
            return _result(request_id, {})
        if method == "initialize":
            offered = params.get("protocolVersion")
            chosen = (
                offered
                if isinstance(offered, str) and offered in SUPPORTED_PROTOCOL_VERSIONS
                else SUPPORTED_PROTOCOL_VERSIONS[0]
            )
            self._initialized = True
            return _result(
                request_id,
                {
                    "protocolVersion": chosen,
                    "capabilities": {"tools": {}},
                    "serverInfo": SERVER_INFO,
                },
            )
        if method in ("tools/list", "tools/call"):
            if not self._initialized:
                return _error(request_id, INVALID_REQUEST, MESSAGE_NOT_INITIALIZED)
            if method == "tools/list":
                return _result(request_id, self._dispatcher.tool_list())
            return self._call(request_id, params)
        return _error(request_id, METHOD_NOT_FOUND, MESSAGE_METHOD_NOT_FOUND)

    def _call(self, request_id: RequestId, params: dict[str, object]) -> bytes:
        name = params.get("name")
        if not isinstance(name, str) or not name:
            return _error(request_id, INVALID_PARAMS, MESSAGE_INVALID_PARAMS)
        raw_arguments = params.get("arguments", {})
        if not isinstance(raw_arguments, dict):
            return _error(request_id, INVALID_PARAMS, MESSAGE_INVALID_PARAMS)
        arguments = cast("dict[str, JsonValue]", raw_arguments)
        log, call_id = self._dispatcher.calls, tool_use_id(params)
        number = 0 if log is None else log.received(call_id)
        try:
            outcome = self._dispatcher.registry.call(name, arguments, call_id=call_id)
        except Exception:
            outcome = ToolResult.text(INTERNAL_TOOL_ERROR, is_error=True)
        if log is not None:
            log.done(number, call_id, outcome.fact)
        return _result(request_id, outcome.to_json())


def serve_stream(connection: McpConnection, reader: BinaryIO, writer: BinaryIO) -> None:
    """Answer each line from ``reader`` on ``writer`` until the stream ends or a line is long."""
    try:
        while True:
            line = reader.readline(MAX_MESSAGE_BYTES + 1)
            if not line:
                return
            if len(line) > MAX_MESSAGE_BYTES and not line.endswith(b"\n"):
                # There is no way to find the next message boundary: answer once and stop.
                writer.write(_error(None, PARSE_ERROR, MESSAGE_PARSE_ERROR))
                writer.flush()
                return
            answer = connection.handle_line(line)
            if answer is not None:
                writer.write(answer)
                writer.flush()
    except OSError:
        return
