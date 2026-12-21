"""The socket: private files, framing errors, and the command-line entry point."""

from __future__ import annotations

import errno
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from crossguard_contracts import PolicyOutcome
from crossguard_harness.base import HarnessError
from crossguard_harness.pdp import PdpServer
from crossguard_harness.pdp_client import MAX_LINE_BYTES, SocketPdpClient
from crossguard_harness.pdp_config import PdpConfig, write_pdp_config
from crossguard_harness.policy_bundle import SNAPSHOT_DIR_NAME, bundle_version
from crossguard_harness.policy_engine import ProfileFacts

from .conftest import ROOT, MakePdp, MakeRequest

REPO_POLICY = str(Path(__file__).resolve().parents[3] / "policy")
SOCKET_NAME = "pdp.sock"

Exchange = Callable[[bytes], bytes]


class Running:
    def __init__(self, server: PdpServer, thread: threading.Thread, path: str) -> None:
        self.server = server
        self.thread = thread
        self.path = path

    def exchange(self, payload: bytes, *, half_close: bool = True) -> bytes:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(5)
            sock.connect(self.path)
            sock.sendall(payload)
            if half_close:
                # The server answers as soon as it has a whole line and closes; on macOS a
                # shutdown after that close fails with ENOTCONN, and the answer is still
                # waiting to be read.
                try:
                    sock.shutdown(socket.SHUT_WR)
                except OSError as error:
                    if error.errno != errno.ENOTCONN:
                        raise
            received = bytearray()
            while chunk := sock.recv(65536):
                received += chunk
            return bytes(received)


@pytest.fixture
def running(make_pdp: MakePdp, pdp_session_dir: str) -> Iterator[Running]:
    built = make_pdp()
    path = os.path.join(pdp_session_dir, SOCKET_NAME)
    server = PdpServer(path, built.pdp)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield Running(server, thread, path)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_the_socket_is_private(running: Running) -> None:
    assert stat.S_IMODE(os.stat(running.path).st_mode) == 0o600
    assert running.server.socket.family == socket.AF_UNIX


def test_a_session_directory_that_others_can_enter_is_refused(
    make_pdp: MakePdp, pdp_session_dir: str
) -> None:
    os.chmod(pdp_session_dir, 0o755)
    with pytest.raises(HarnessError):
        PdpServer(os.path.join(pdp_session_dir, SOCKET_NAME), make_pdp().pdp)


def test_a_regular_file_at_the_socket_path_is_refused(
    make_pdp: MakePdp, pdp_session_dir: str
) -> None:
    path = os.path.join(pdp_session_dir, SOCKET_NAME)
    Path(path).write_text("not a socket", encoding="utf-8")
    with pytest.raises(HarnessError):
        PdpServer(path, make_pdp().pdp)
    assert Path(path).read_text(encoding="utf-8") == "not a socket"


def test_a_stale_socket_file_is_replaced(make_pdp: MakePdp, pdp_session_dir: str) -> None:
    path = os.path.join(pdp_session_dir, SOCKET_NAME)
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(path)
    stale.close()
    assert os.path.exists(path)
    server = PdpServer(path, make_pdp().pdp)
    try:
        assert stat.S_ISSOCK(os.lstat(path).st_mode)
    finally:
        server.server_close()


def test_an_over_long_line_is_answered_with_an_error(running: Running) -> None:
    answer = running.exchange(b"x" * (MAX_LINE_BYTES + 1), half_close=False)
    assert json.loads(answer) == {"error": "line_too_long"}


def test_a_line_that_is_not_json_is_answered_with_an_error(running: Running) -> None:
    assert json.loads(running.exchange(b"not json\n")) == {"error": "invalid_json"}


def test_a_decide_without_input_is_invalid(running: Running) -> None:
    assert json.loads(running.exchange(b'{"op":"decide"}\n')) == {"error": "invalid_input"}


def test_an_input_that_is_not_a_policy_input_is_invalid(running: Running) -> None:
    line = json.dumps({"op": "decide", "input": {"tool": "Read"}}).encode() + b"\n"
    assert json.loads(running.exchange(line)) == {"error": "invalid_input"}


def test_an_unknown_operation_is_answered_with_an_error(running: Running) -> None:
    assert json.loads(running.exchange(b'{"op":"clear_taint","input":{}}\n')) == {
        "error": "unknown_op"
    }


def test_a_connection_that_sends_nothing_is_closed_without_an_answer(
    running: Running, make_request: MakeRequest
) -> None:
    assert running.exchange(b"") == b""
    decision = SocketPdpClient(running.path).decide(make_request())
    assert decision.effective_decision is PolicyOutcome.ALLOW


def test_a_silent_connection_times_out_and_the_next_client_is_served(
    running: Running, make_request: MakeRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("crossguard_harness.pdp.CONNECTION_TIMEOUT_SECONDS", 0.3)
    silent = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        silent.connect(running.path)
        decision = SocketPdpClient(running.path).decide(make_request())
        assert decision.effective_decision is PolicyOutcome.ALLOW
    finally:
        silent.close()


def test_a_request_over_the_socket_is_decided(running: Running, make_request: MakeRequest) -> None:
    decision = SocketPdpClient(running.path).decide(make_request())
    assert decision.rule_id == "fake.rule"


@pytest.fixture
def launched(pdp_session_dir: str, real_tmp: Path) -> Iterator[Callable[..., PdpConfig]]:
    """Write pdp.json for a workspace in its own directory; clean up nothing else."""
    workspace = real_tmp / "launchws"
    workspace.mkdir()

    def write(**overrides: object) -> PdpConfig:
        fields: dict[str, object] = {
            "config_version": 1,
            "session_dir": pdp_session_dir,
            "workspace_root": str(workspace),
            "root_session": ROOT,
            "profile": "default",
            "manifest_digest": "1" * 64,
            "mode": "enforce",
            "headless": False,
            "policy_dir": os.path.realpath(REPO_POLICY),
            "policy_bundle_version": bundle_version(REPO_POLICY),
            "opa_path": shutil.which("opa") or "/usr/local/bin/opa",
            "secret_paths": [".env"],
            "profile_facts": ProfileFacts(),
        }
        fields.update(overrides)
        config = PdpConfig.model_validate(fields)
        write_pdp_config(config)
        return config

    yield write


def _start(session_dir: str, policy_dir: str) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [
            sys.executable,
            "-I",
            "-m",
            "crossguard_harness.pdp",
            "--session-dir",
            session_dir,
            "--policy-dir",
            policy_dir,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )


def _wait_for_socket(path: str, process: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"the process exited early with {process.returncode}")
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.connect(path)
            return
        except OSError:
            time.sleep(0.05)
        finally:
            probe.close()
    raise AssertionError("the socket did not accept within 10 s")


def test_the_command_line_serves_snapshots_the_bundle_and_stops_on_sigterm(
    pdp_session_dir: str, launched: Callable[..., PdpConfig]
) -> None:
    launched()
    process = _start(pdp_session_dir, REPO_POLICY)
    path = os.path.join(pdp_session_dir, SOCKET_NAME)
    try:
        _wait_for_socket(path, process)
        assert os.path.isdir(os.path.join(pdp_session_dir, SNAPSHOT_DIR_NAME))
        assert os.path.exists(os.path.join(pdp_session_dir, "pdp.started"))
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=10) == 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        if process.stderr is not None:
            process.stderr.close()
    assert not os.path.lexists(path)


@pytest.mark.skipif(shutil.which("opa") is None, reason="opa is not on PATH")
def test_the_command_line_decides_with_the_real_engine(
    pdp_session_dir: str, launched: Callable[..., PdpConfig], make_request: MakeRequest
) -> None:
    launched()
    process = _start(pdp_session_dir, REPO_POLICY)
    path = os.path.join(pdp_session_dir, SOCKET_NAME)
    try:
        _wait_for_socket(path, process)
        decision = SocketPdpClient(path).decide(make_request())
        assert decision.policy_bundle_version == bundle_version(REPO_POLICY)
        assert decision.rule_id != "pdp.engine_unavailable"
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=10) == 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        if process.stderr is not None:
            process.stderr.close()


def _expect_refusal(session_dir: str, policy_dir: str) -> str:
    process = _start(session_dir, policy_dir)
    try:
        _, stderr = process.communicate(timeout=10)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
    assert process.returncode == 2
    text = stderr.decode("utf-8")
    assert any(line.startswith("crossguard pdp:") for line in text.splitlines())
    assert not os.path.lexists(os.path.join(session_dir, SOCKET_NAME))
    return text


def test_a_policy_directory_inside_the_workspace_is_refused(
    pdp_session_dir: str, launched: Callable[..., PdpConfig], real_tmp: Path
) -> None:
    config = launched()
    inside = Path(config.workspace_root, "policy")
    shutil.copytree(REPO_POLICY, inside)
    text = _expect_refusal(pdp_session_dir, str(inside))
    assert "inside the workspace" in text


def test_a_recorded_bundle_version_that_differs_is_refused(
    pdp_session_dir: str, launched: Callable[..., PdpConfig]
) -> None:
    launched(policy_bundle_version="0.0.0+sha256.deadbeefdead")
    text = _expect_refusal(pdp_session_dir, REPO_POLICY)
    assert "recorded" in text


def test_another_policy_directory_than_the_recorded_one_is_refused(
    pdp_session_dir: str, launched: Callable[..., PdpConfig], real_tmp: Path
) -> None:
    launched()
    copy = real_tmp / "policy-copy"
    shutil.copytree(REPO_POLICY, copy)
    _expect_refusal(pdp_session_dir, str(copy))


def test_a_missing_configuration_is_refused(pdp_session_dir: str) -> None:
    _expect_refusal(pdp_session_dir, REPO_POLICY)


def test_the_module_opens_no_tcp_socket() -> None:
    source = Path(__file__).resolve().parents[2] / "src" / "crossguard_harness" / "pdp.py"
    code = [
        line
        for line in source.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    ]
    assert not any("AF_INET" in line for line in code)
