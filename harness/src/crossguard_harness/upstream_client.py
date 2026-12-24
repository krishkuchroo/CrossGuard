"""A small MCP client over stdio for one upstream server (D-02, D-08).

Newline-delimited JSON-RPC 2.0, standard library only. A reader thread routes each
response to the caller waiting on its id. Everything an upstream says about a failure is
dropped: a caller sees an ``UpstreamFailure`` whose ``kind`` is one of three fixed words.
"""

from __future__ import annotations

import contextlib
import json
import queue
import threading
from collections.abc import Mapping
from typing import IO, Literal, Protocol

from pydantic import JsonValue

from crossguard_contracts import canonical_json

MAX_UPSTREAM_MESSAGE_BYTES = 4 * 1024 * 1024
MAX_RESULT_BYTES = 1_048_576
CLIENT_PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO: dict[str, JsonValue] = {"name": "crossguard-proxy", "version": "0.1.0"}
METHOD_NOT_FOUND = -32601
_CLOSE_WAIT_SECONDS = 2.0

FailureKind = Literal["timeout", "transport", "error"]
JsonObject = dict[str, JsonValue]


class UpstreamProcess(Protocol):
    """What the client needs from a started upstream; ``subprocess.Popen`` satisfies it."""

    @property
    def stdin(self) -> IO[bytes] | None: ...

    @property
    def stdout(self) -> IO[bytes] | None: ...

    def poll(self) -> int | None: ...

    def kill(self) -> None: ...

    def wait(self, timeout: float | None = None) -> int: ...


class UpstreamFailure(Exception):
    """A request to an upstream failed. Carries a kind and nothing the upstream said."""

    def __init__(self, kind: FailureKind, *, sent: bool = False) -> None:
        super().__init__(kind)
        self.kind: FailureKind = kind
        self.sent = sent
        """True when the request was written in full, so the upstream may have acted on it."""


class UpstreamTooLarge(UpstreamFailure):
    """The tool list passed the page or tool cap."""

    def __init__(self) -> None:
        super().__init__("error")


class UpstreamClient:
    def __init__(self, process: UpstreamProcess) -> None:
        if process.stdin is None or process.stdout is None:
            raise UpstreamFailure("transport")
        self._process = process
        self._stdin: IO[bytes] = process.stdin
        self._stdout: IO[bytes] = process.stdout
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._pending: dict[int, queue.Queue[JsonObject | None]] = {}
        self._next_id = 0
        self._closed = False
        self._reader = threading.Thread(target=self._read_loop, name="upstream-reader", daemon=True)
        self._reader.start()

    # -- reading ---------------------------------------------------------------------------

    def _read_loop(self) -> None:
        try:
            while True:
                line = self._stdout.readline(MAX_UPSTREAM_MESSAGE_BYTES + 1)
                if not line:
                    break
                if len(line) > MAX_UPSTREAM_MESSAGE_BYTES:
                    self._kill()
                    break
                self._dispatch(line)
        except (OSError, ValueError):
            pass
        finally:
            self._fail_pending()

    def _dispatch(self, line: bytes) -> None:
        try:
            message = json.loads(line)
        except (ValueError, RecursionError):
            return
        if not isinstance(message, dict):
            return
        body: JsonObject = message  # pyright: ignore[reportUnknownVariableType]
        if isinstance(body.get("method"), str):
            if "id" in body:
                self._refuse_request(body["id"])
            return
        message_id = body.get("id")
        if type(message_id) is not int:
            return
        with self._lock:
            waiting = self._pending.get(message_id)
        if waiting is not None:
            waiting.put(body)

    def _refuse_request(self, request_id: JsonValue) -> None:
        # The proxy declares no client capability, so every server request is unknown to it.
        reply: JsonObject = {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": METHOD_NOT_FOUND, "message": "Method not found"},
        }
        with contextlib.suppress(UpstreamFailure):
            self._send(reply)

    def _fail_pending(self) -> None:
        with self._lock:
            self._closed = True
            waiting = list(self._pending.values())
        for channel in waiting:
            channel.put(None)

    def _kill(self) -> None:
        with contextlib.suppress(OSError):
            self._process.kill()

    # -- writing ---------------------------------------------------------------------------

    def _send(self, message: Mapping[str, JsonValue]) -> None:
        data = json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
        with self._write_lock:
            try:
                self._stdin.write(data)
                self._stdin.flush()
            except (OSError, ValueError):
                raise UpstreamFailure("transport") from None

    def request(self, method: str, params: JsonObject, *, timeout: float) -> JsonObject:
        with self._lock:
            if self._closed:
                raise UpstreamFailure("transport")
            self._next_id += 1
            request_id = self._next_id
            channel: queue.Queue[JsonObject | None] = queue.Queue()
            self._pending[request_id] = channel
        try:
            self._send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
            try:
                answer = channel.get(timeout=timeout)
            except queue.Empty:
                raise UpstreamFailure("timeout", sent=True) from None
        finally:
            with self._lock:
                self._pending.pop(request_id, None)
        if answer is None:
            raise UpstreamFailure("transport", sent=True)
        result = answer.get("result")
        if "error" in answer or not isinstance(result, dict):
            # The error's message and data are not read.
            raise UpstreamFailure("error")
        return result

    def notify(self, method: str, params: JsonObject) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    # -- MCP -------------------------------------------------------------------------------

    def initialize(self, *, timeout: float) -> None:
        self.request(
            "initialize",
            {
                "protocolVersion": CLIENT_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": dict(CLIENT_INFO),
            },
            timeout=timeout,
        )
        self.notify("notifications/initialized", {})

    def list_tools(self, *, timeout: float, max_pages: int, max_tools: int) -> list[JsonObject]:
        tools: list[JsonObject] = []
        cursor: str | None = None
        for _ in range(max_pages):
            params: JsonObject = {} if cursor is None else {"cursor": cursor}
            page = self.request("tools/list", params, timeout=timeout)
            offered = page.get("tools")
            if not isinstance(offered, list):
                raise UpstreamFailure("error")
            for entry in offered:
                if not isinstance(entry, dict):
                    raise UpstreamFailure("error")
                tools.append(entry)
            if len(tools) > max_tools:
                raise UpstreamTooLarge
            next_cursor = page.get("nextCursor")
            if next_cursor is None:
                return tools
            if not isinstance(next_cursor, str) or not next_cursor:
                raise UpstreamFailure("error")
            cursor = next_cursor
        raise UpstreamTooLarge

    def call_tool(self, name: str, arguments: JsonObject, *, timeout: float) -> JsonObject:
        result = self.request("tools/call", {"name": name, "arguments": arguments}, timeout=timeout)
        content = result.get("content")
        if not isinstance(content, list) or not all(isinstance(item, dict) for item in content):
            raise UpstreamFailure("error")
        try:
            size = len(canonical_json(result).encode("utf-8", errors="surrogatepass"))
        except (TypeError, ValueError, RecursionError):
            raise UpstreamFailure("error") from None
        if size > MAX_RESULT_BYTES:
            raise UpstreamFailure("error")
        return result

    def close(self) -> None:
        self._fail_pending()
        self._kill()
        for stream in (self._stdin, self._stdout):
            with contextlib.suppress(OSError, ValueError):
                stream.close()
        with contextlib.suppress(Exception):
            self._process.wait(timeout=_CLOSE_WAIT_SECONDS)
