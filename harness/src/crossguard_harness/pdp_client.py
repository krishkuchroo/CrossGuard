"""The wire between the hook client and the policy decision point (D-11).

One connection carries one request: a JSON line ``{"op": "decide", "input": <PolicyInput>}``,
with a ``note`` when there is one, and one JSON line back. The server imports the helpers here,
so both ends frame and bound lines the same way.
"""

from __future__ import annotations

import json
import socket
from typing import Protocol

from pydantic import Field, ValidationError

from crossguard_contracts import PolicyDecision, PolicyInput

from .base import HarnessModel

MAX_LINE_BYTES = 1_048_576
OP_DECIDE = "decide"
PDP_TIMEOUT_SECONDS = 4.0
_CHUNK_BYTES = 65_536


class PdpUnreachable(ConnectionError):
    """The decision point gave no usable answer. ``kind`` says how."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


class CallNote(HarnessModel):
    """What the decision point needs of a call to know it again, beside the ``PolicyInput``.

    Left out, nothing is harmless, nothing counts as approved and nothing is handed over.
    """

    tool_use_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{1,128}$")
    harmless: bool = False
    fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class NotedInput(PolicyInput):
    """A ``PolicyInput`` with its note. On the wire the two are apart."""

    note: CallNote = Field(default_factory=CallNote)


def note_of(request: PolicyInput) -> CallNote:
    return request.note if isinstance(request, NotedInput) else CallNote()


class PdpClient(Protocol):
    def decide(self, request: PolicyInput) -> PolicyDecision:
        """Ask for a decision; raises a ``ConnectionError`` when there is no usable answer."""
        ...


def encode_request(request: PolicyInput) -> bytes:
    body = {"op": OP_DECIDE, "input": request.model_dump(mode="json", exclude={"note"})}
    if isinstance(request, NotedInput):
        body["note"] = request.note.model_dump(mode="json")
    return json.dumps(body).encode("utf-8") + b"\n"


def read_line(sock: socket.socket, *, limit: int = MAX_LINE_BYTES) -> bytes:
    """Read up to the first newline (or the end of the stream); ``ValueError`` past ``limit``."""
    buffer = bytearray()
    while True:
        chunk = sock.recv(_CHUNK_BYTES)
        if not chunk:
            return bytes(buffer)
        newline = chunk.find(b"\n")
        buffer += chunk if newline < 0 else chunk[:newline]
        if len(buffer) > limit:
            raise ValueError("line is longer than the limit")
        if newline >= 0:
            return bytes(buffer)


def decode_decision(line: bytes) -> PolicyDecision:
    """Validate one answer line; anything that is not a ``PolicyDecision`` raises."""
    return PolicyDecision.model_validate_json(line)


class SocketPdpClient:
    def __init__(self, socket_path: str, *, timeout: float = PDP_TIMEOUT_SECONDS) -> None:
        self.socket_path = socket_path
        self.timeout = timeout

    def decide(self, request: PolicyInput) -> PolicyDecision:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            try:
                sock.connect(self.socket_path)
                sock.sendall(encode_request(request))
            except TimeoutError as error:
                raise PdpUnreachable("timeout") from error
            except OSError as error:
                raise PdpUnreachable("connect_failed") from error
            try:
                return decode_decision(read_line(sock))
            except TimeoutError as error:
                raise PdpUnreachable("timeout") from error
            except (OSError, ValueError, ValidationError) as error:
                raise PdpUnreachable("bad_answer") from error
