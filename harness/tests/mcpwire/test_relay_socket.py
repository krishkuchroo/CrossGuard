"""The socket server and the relay: modes, limits and exit paths."""

from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import sys
import threading

import pytest

from crossguard_harness.base import HarnessError
from crossguard_harness.mcp_server import McpDispatcher
from crossguard_harness.proxy_relay import PROXY_SOCKET_NAME, main
from crossguard_harness.proxy_socket import MAX_CONNECTIONS, ProxySocketServer

from .conftest import RunningProxy, StaticRegistry

PING = b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'


def _connect(session_dir: str) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(5.0)
    sock.connect(os.path.join(session_dir, PROXY_SOCKET_NAME))
    return sock


def _relay(*arguments: str, stdin: bytes = b"") -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-I", "-m", "crossguard_harness.proxy_relay", *arguments],
        input=stdin,
        env={"PATH": os.defpath},
        capture_output=True,
        timeout=20,
        check=False,
    )


def test_the_socket_is_mode_0600(running_proxy: RunningProxy) -> None:
    session_dir = running_proxy(StaticRegistry())
    mode = stat.S_IMODE(os.lstat(os.path.join(session_dir, PROXY_SOCKET_NAME)).st_mode)
    assert mode == 0o600


def test_a_directory_that_is_not_private_is_refused(short_dir: str) -> None:
    os.chmod(short_dir, 0o755)
    with pytest.raises(HarnessError):
        ProxySocketServer(
            os.path.join(short_dir, PROXY_SOCKET_NAME), McpDispatcher(StaticRegistry())
        )


def test_a_fifth_connection_is_closed_at_once_and_four_still_answer(
    running_proxy: RunningProxy,
) -> None:
    session_dir = running_proxy(StaticRegistry())
    held = [_connect(session_dir) for _ in range(MAX_CONNECTIONS)]
    try:
        for sock in held:
            sock.sendall(PING)
            assert json.loads(sock.makefile("rb").readline())["result"] == {}
        fifth = _connect(session_dir)
        try:
            fifth.settimeout(2.0)
            assert fifth.recv(1) == b""
        finally:
            fifth.close()
        for sock in held:
            sock.sendall(PING)
            assert json.loads(sock.makefile("rb").readline())["result"] == {}
    finally:
        for sock in held:
            sock.close()


def test_a_fifth_connection_that_sends_at_once_gets_no_answer(running_proxy: RunningProxy) -> None:
    session_dir = running_proxy(StaticRegistry())
    held = [_connect(session_dir) for _ in range(MAX_CONNECTIONS)]
    for sock in held:
        sock.sendall(PING)
        assert json.loads(sock.makefile("rb").readline())["result"] == {}
    fifth = _connect(session_dir)
    try:
        fifth.sendall(PING)
        assert fifth.recv(1) == b""
    except (ConnectionResetError, BrokenPipeError):
        # On Linux a close with unread data resets the other side instead of ending the stream.
        pass
    finally:
        for sock in (fifth, *held):
            sock.close()


def test_a_slot_is_free_again_after_a_connection_ends(
    running_proxy: RunningProxy, proxy_servers: list[ProxySocketServer]
) -> None:
    session_dir = running_proxy(StaticRegistry())
    held = [_connect(session_dir) for _ in range(MAX_CONNECTIONS)]
    for sock in held:
        sock.sendall(PING)
        assert json.loads(sock.makefile("rb").readline())["result"] == {}
    slots = proxy_servers[0].slots
    assert not slots.acquire(blocking=False)
    held[0].close()
    # The server notices the end a moment later. From then on a connection has to be served.
    assert slots.acquire(timeout=5.0)
    slots.release()
    again = _connect(session_dir)
    try:
        again.sendall(PING)
        assert json.loads(again.makefile("rb").readline())["result"] == {}
    finally:
        for sock in (again, *held[1:]):
            sock.close()


def test_the_relay_exits_1_with_a_fixed_line_when_there_is_no_socket(short_dir: str) -> None:
    done = _relay("--session-dir", short_dir)
    assert done.returncode == 1
    assert done.stdout == b""
    assert done.stderr == b"crossguard proxy relay: the proxy socket is not reachable\n"


@pytest.mark.parametrize("arguments", [["--session-dir", "relative/dir"], [], ["--other", "/tmp"]])
def test_the_relay_refuses_a_missing_or_relative_session_dir(arguments: list[str]) -> None:
    done = _relay(*arguments)
    assert done.returncode == 2
    assert done.stdout == b""
    assert b"--session-dir must be an absolute path" in done.stderr


def test_the_relay_main_accepts_the_equals_form(
    short_dir: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([f"--session-dir={short_dir}"]) == 1
    assert "not reachable" in capsys.readouterr().err


def test_the_relay_exits_0_when_the_server_closes_the_connection(short_dir: str) -> None:
    path = os.path.join(short_dir, PROXY_SOCKET_NAME)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    listener.listen(1)

    def accept_and_close() -> None:
        connection, _ = listener.accept()
        connection.close()

    thread = threading.Thread(target=accept_and_close, daemon=True)
    thread.start()
    process = subprocess.Popen(
        [sys.executable, "-I", "-m", "crossguard_harness.proxy_relay", "--session-dir", short_dir],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={"PATH": os.defpath},
    )
    try:
        process.communicate(timeout=20)
    finally:
        listener.close()
        thread.join(timeout=5.0)
    assert process.returncode == 0


def test_the_answer_to_the_last_request_arrives_after_the_end_of_input(
    running_proxy: RunningProxy,
) -> None:
    session_dir = running_proxy(StaticRegistry())
    done = _relay("--session-dir", session_dir, stdin=PING)
    assert done.returncode == 0
    assert json.loads(done.stdout)["result"] == {}
