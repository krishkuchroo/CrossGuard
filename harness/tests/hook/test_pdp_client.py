"""The socket client against a small in-test server."""

from __future__ import annotations

import json
import os
import shutil
import socket
import tempfile
import threading
from collections.abc import Callable, Iterator

import pytest

from crossguard_contracts import (
    NormalisedArgs,
    PolicyInput,
    PolicyOutcome,
    PolicySource,
)
from crossguard_harness.pdp_client import (
    MAX_LINE_BYTES,
    OP_DECIDE,
    PdpUnreachable,
    SocketPdpClient,
    decode_decision,
    encode_request,
    read_line,
)
from crossguard_testkit.fake_pdp import make_decision

Handler = Callable[[socket.socket, list[bytes]], None]


def _request() -> PolicyInput:
    return PolicyInput(
        source=PolicySource.HOOK,
        session_id="s-1",
        root_session="root-1",
        agent_id="main",
        seq=4,
        tool="Read",
        args=NormalisedArgs(paths=["/work/a.txt"]),
        args_digest="c" * 64,
        arg_labels=[],
        profile="default",
        manifest_digest="d" * 64,
    )


@pytest.fixture
def socket_dir() -> Iterator[str]:
    path = os.path.realpath(tempfile.mkdtemp(prefix="cgp-", dir="/tmp"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


class Server:
    def __init__(self, directory: str, handler: Handler) -> None:
        self.path = os.path.join(directory, "pdp.sock")
        self.received: list[bytes] = []
        self.release = threading.Event()
        self._handler = handler
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(self.path)
        self._listener.listen(1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        try:
            connection, _ = self._listener.accept()
        except OSError:
            return
        with connection:
            self._handler(connection, self.received)

    def close(self) -> None:
        self.release.set()
        self._listener.close()
        self._thread.join(timeout=2)


@pytest.fixture
def serve(socket_dir: str) -> Iterator[Callable[[Handler], Server]]:
    servers: list[Server] = []

    def start(handler: Handler) -> Server:
        server = Server(socket_dir, handler)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()


def _answer(payload: bytes) -> Handler:
    def handle(connection: socket.socket, received: list[bytes]) -> None:
        received.append(read_line(connection))
        connection.sendall(payload)

    return handle


def test_a_valid_line_is_a_decision_and_the_server_reads_one_decide_line(
    serve: Callable[[Handler], Server],
) -> None:
    decision = make_decision(PolicyOutcome.DENY, "r.one", "because", "never")
    server = serve(_answer(decision.model_dump_json().encode() + b"\n"))
    answer = SocketPdpClient(server.path).decide(_request())
    assert answer == decision
    sent = json.loads(server.received[0])
    assert sent["op"] == OP_DECIDE
    assert sent["input"] == _request().model_dump(mode="json")


@pytest.mark.parametrize("payload", [b'{"error":"unknown_op"}\n', b"not json\n", b"", b"[]\n"])
def test_anything_but_a_decision_is_a_bad_answer(
    serve: Callable[[Handler], Server], payload: bytes
) -> None:
    server = serve(_answer(payload))
    with pytest.raises(PdpUnreachable) as caught:
        SocketPdpClient(server.path).decide(_request())
    assert caught.value.kind == "bad_answer"


def test_an_answer_past_the_line_limit_is_a_bad_answer(
    serve: Callable[[Handler], Server],
) -> None:
    server = serve(_answer(b"x" * (MAX_LINE_BYTES + 10)))
    with pytest.raises(PdpUnreachable) as caught:
        SocketPdpClient(server.path).decide(_request())
    assert caught.value.kind == "bad_answer"


def test_silence_is_a_timeout(serve: Callable[[Handler], Server]) -> None:
    def silent(connection: socket.socket, received: list[bytes]) -> None:
        received.append(read_line(connection))
        server.release.wait(timeout=3)

    server = serve(silent)
    with pytest.raises(PdpUnreachable) as caught:
        SocketPdpClient(server.path, timeout=0.3).decide(_request())
    assert caught.value.kind == "timeout"


def test_no_socket_is_connect_failed(socket_dir: str) -> None:
    with pytest.raises(PdpUnreachable) as caught:
        SocketPdpClient(os.path.join(socket_dir, "missing.sock")).decide(_request())
    assert caught.value.kind == "connect_failed"
    assert isinstance(caught.value, ConnectionError)


def test_an_unreachable_error_is_a_connection_error() -> None:
    assert issubclass(PdpUnreachable, ConnectionError)


def test_read_line_stops_at_the_newline_and_at_the_end_of_the_stream() -> None:
    left, right = socket.socketpair()
    with left, right:
        left.sendall(b"first\nsecond")
        assert read_line(right) == b"first"
    left, right = socket.socketpair()
    with left, right:
        left.sendall(b"no newline")
        left.shutdown(socket.SHUT_WR)
        assert read_line(right) == b"no newline"


def test_read_line_refuses_past_its_limit() -> None:
    left, right = socket.socketpair()
    with left, right:
        left.sendall(b"x" * 50)
        with pytest.raises(ValueError):
            read_line(right, limit=10)


def test_the_request_is_one_json_line() -> None:
    line = encode_request(_request())
    assert line.endswith(b"\n")
    assert line.count(b"\n") == 1
    assert json.loads(line)["op"] == OP_DECIDE


def test_decode_decision_round_trips() -> None:
    decision = make_decision(PolicyOutcome.ALLOW, "r.ok", "fine")
    assert decode_decision(decision.model_dump_json().encode()) == decision
