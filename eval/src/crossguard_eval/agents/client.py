"""The other end of the test server: it plays given calls to it, without an agent."""

from __future__ import annotations

import os
import select
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import IO, Any, Final

from pydantic import BaseModel, ConfigDict, TypeAdapter

from ..errors import EvalError
from ..untrusted import parse_json
from .processes import started
from .tasks import ToolCall

ANSWER_SECONDS: Final = 60.0
_PROGRAM: Final = Path(__file__).with_name("mcp_server.py")


class _Reply(BaseModel):
    model_config = ConfigDict(extra="ignore", strict=True, frozen=True)

    id: int
    result: dict[str, Any] | None = None


_REPLY: Final = TypeAdapter(_Reply)
_REQUEST: Final[TypeAdapter[dict[str, Any]]] = TypeAdapter(dict[str, Any])


class ServerBroke(EvalError):
    """The test server ended or gave no answer in time."""


def _line(stream: IO[bytes], seconds: float) -> bytes:
    """The next line of the server. It writes one for each request and nothing else."""
    end = time.monotonic() + seconds
    data = bytearray()
    while not data.endswith(b"\n"):
        ready, _, _ = select.select([stream], [], [], max(end - time.monotonic(), 0))
        part = os.read(stream.fileno(), 65536) if ready else b""
        if not part:
            raise ServerBroke("the test server gave no answer")
        data += part
    return bytes(data)


def server_command(directory: Path) -> tuple[str, ...]:
    return (sys.executable, "-I", str(_PROGRAM), str(directory))


def play(directory: Path, calls: Sequence[ToolCall]) -> list[dict[str, Any]]:
    """Start the server of a directory, make the calls in order and end it. Gives its tools."""
    environment = {"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C.UTF-8"}
    requests: list[tuple[str, dict[str, Any]]] = [
        ("initialize", {}),
        ("tools/list", {}),
        *(("tools/call", {"name": call.tool, "arguments": dict(call.arguments)}) for call in calls),
    ]
    tools: list[dict[str, Any]] = []
    with started(server_command(directory), env=environment, cwd=directory) as process:
        assert process.stdin and process.stdout
        for number, (method, given) in enumerate(requests):
            request = {"jsonrpc": "2.0", "id": number, "method": method, "params": given}
            try:
                process.stdin.write(_REQUEST.dump_json(request) + b"\n")
                process.stdin.flush()
            except OSError:
                raise ServerBroke("the test server ended") from None
            reply = parse_json(_REPLY, _line(process.stdout, ANSWER_SECONDS), "an answer")
            if reply.id != number or reply.result is None:
                raise ServerBroke("the test server gave another answer than asked for")
            if method == "tools/list":
                tools = reply.result["tools"]
    return tools
