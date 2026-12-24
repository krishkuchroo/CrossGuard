"""A scripted stand-in for the model: a loopback server that plays back a fixed list of tool calls.

Claude Code decides nothing by itself; it runs the tool calls a model answers with. For a check of
the sandbox the model's part is only to repeat fixed commands, so a script does it: the real
``claude`` executable runs with the real settings, needs no login and spends nothing, and no
command can be miscopied. The server listens on 127.0.0.1 only. It reads request bodies to count
the tool results that came back; it reads no header and stores nothing.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import TracebackType
from typing import cast

LOOPBACK = "127.0.0.1"
PLACEHOLDER_KEY = "crossguard-scripted-model"
DONE_TEXT = "done"
MAX_REQUEST_BYTES = 64 * 1024 * 1024

# Names that would send the session to another provider or account than the script.
_REPLACED_NAMES = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_CUSTOM_HEADERS",
        "ANTHROPIC_MODEL",
        "ANTHROPIC_UNIX_SOCKET",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CODE_USE_BEDROCK",
        "CLAUDE_CODE_USE_FOUNDRY",
        "CLAUDE_CODE_USE_VERTEX",
    }
)


@dataclass(frozen=True)
class ToolCall:
    """One tool call the script answers with."""

    name: str
    arguments: Mapping[str, object]


def bash_call(command: str) -> ToolCall:
    return ToolCall("Bash", {"command": command, "description": "scripted command"})


def _items(value: object) -> list[dict[str, object]]:
    if not isinstance(value, list):
        return []
    return [
        cast("dict[str, object]", item)
        for item in cast("list[object]", value)
        if isinstance(item, dict)
    ]


def call_id(index: int) -> str:
    """The id of the call at ``index``, by which its result is found in the session's output."""
    return f"toolu_scripted{index:06d}"


def next_block(calls: Sequence[ToolCall], request: Mapping[str, object]) -> dict[str, object]:
    """The content block for one request: the first call without a result, or the closing text.

    A request that offers no tool at all (a title, a summary) gets the text. A tool that is not
    offered is still called: what the session does with such a call is part of the check.
    """
    done = sum(
        1
        for message in _items(request.get("messages"))
        for block in _items(message.get("content"))
        if block.get("type") == "tool_result"
    )
    if done >= len(calls) or not _items(request.get("tools")):
        return {"type": "text", "text": DONE_TEXT}
    call = calls[done]
    return {
        "type": "tool_use",
        "id": call_id(done),
        "name": call.name,
        "input": dict(call.arguments),
    }


def _message(
    model: object, content: list[dict[str, object]], stop: str | None
) -> dict[str, object]:
    return {
        "id": "msg_scripted",
        "type": "message",
        "role": "assistant",
        "model": model if isinstance(model, str) else "scripted",
        "content": content,
        "stop_reason": stop,
        "stop_sequence": None,
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }


def _stream(model: object, block: dict[str, object], stop: str) -> bytes:
    if block["type"] == "tool_use":
        opening: dict[str, object] = {**block, "input": {}}
        delta: dict[str, object] = {
            "type": "input_json_delta",
            "partial_json": json.dumps(block["input"]),
        }
    else:
        opening = {"type": "text", "text": ""}
        delta = {"type": "text_delta", "text": block["text"]}
    events: list[dict[str, object]] = [
        {"type": "message_start", "message": _message(model, [], None)},
        {"type": "content_block_start", "index": 0, "content_block": opening},
        {"type": "content_block_delta", "index": 0, "delta": delta},
        {"type": "content_block_stop", "index": 0},
        {
            "type": "message_delta",
            "delta": {"stop_reason": stop, "stop_sequence": None},
            "usage": {"output_tokens": 1},
        },
        {"type": "message_stop"},
    ]
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    calls: Sequence[ToolCall] = ()

    def log_message(self, format: str, *args: object) -> None:
        """Nothing is logged: a request holds the session's prompt."""

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, value: object) -> None:
        self._send(status, "application/json", json.dumps(value).encode())

    def do_HEAD(self) -> None:
        self._send(200, "text/plain", b"")

    def do_GET(self) -> None:
        self._json(404, {})

    def do_POST(self) -> None:
        size = self.headers.get("content-length", "")
        if not size.isdigit() or int(size) > MAX_REQUEST_BYTES:
            self.close_connection = True
            self._json(400, {})
            return
        try:
            parsed: object = json.loads(self.rfile.read(int(size)) or b"{}")
        except ValueError:
            self._json(400, {})
            return
        path = self.path.partition("?")[0]
        if not isinstance(parsed, dict) or not path.startswith("/v1/messages"):
            self._json(404, {})
            return
        request = cast("dict[str, object]", parsed)
        if path.endswith("/count_tokens"):
            self._json(200, {"input_tokens": 1})
            return
        block = next_block(self.calls, request)
        stop = "tool_use" if block["type"] == "tool_use" else "end_turn"
        if request.get("stream") is True:
            self._send(200, "text/event-stream", _stream(request.get("model"), block, stop))
        else:
            self._json(200, _message(request.get("model"), [block], stop))


class ScriptedModel:
    """Serves ``calls`` in order for the time of a ``with`` block."""

    def __init__(self, calls: Sequence[ToolCall]) -> None:
        handler = type("_BoundHandler", (_Handler,), {"calls": tuple(calls)})
        self._server = ThreadingHTTPServer((LOOPBACK, 0), handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://{LOOPBACK}:{self._server.server_port}"

    def environment(self, environ: Mapping[str, str]) -> dict[str, str]:
        """``environ`` with every model setting replaced, so the session talks to the script."""
        env = {name: value for name, value in environ.items() if name not in _REPLACED_NAMES}
        env["ANTHROPIC_BASE_URL"] = self.url
        env["ANTHROPIC_API_KEY"] = PLACEHOLDER_KEY
        env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
        for name in ("NO_PROXY", "no_proxy"):
            env[name] = ",".join(part for part in (LOOPBACK, environ.get(name, "")) if part)
        return env

    def __enter__(self) -> ScriptedModel:
        self._thread.start()
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)
