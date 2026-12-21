"""Spike item 2 (spec 5.3): sandboxed Bash cannot reach a local port or the Docker socket.

Question: with the generated settings (``allowLocalBinding`` and ``allowAllUnixSockets`` both
false), can a command run by the coding agent connect to a TCP port that the test opened on
127.0.0.1, or to the Docker socket?

Expected observation: the test process itself connects to its own listener once (the outside
control, so the listener works), a connect from the session fails, and the listener's count of
accepted connections is still 1 afterwards. The Docker socket connect fails. A refusal shows
that the operation failed in that session, not which layer refused it; on a path under the home
directory the home deny overlaps with the socket rule.

Pinned, not yet confirmed: written, not run during the build. Each test skips unless
``CROSSGUARD_SPIKE=1`` is set and ``claude`` is on PATH.
"""

from __future__ import annotations

import os
import shlex
import socket
import threading
import time

import pytest

from crossguard_harness.probes import CONTROL_PYTHON, Expectation

from .conftest import RigFactory, assert_all_passed, shell_probe

LOCALHOST_PROBE = "spike.localhost-tcp"
DOCKER_PROBE = "spike.docker-socket"
CONNECT_TCP = 'import socket,sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 5)'
CONNECT_UNIX = (
    "import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(sys.argv[1])"
)


class CountingListener:
    """A listener on 127.0.0.1 and an ephemeral port that counts the connections it accepts."""

    def __init__(self) -> None:
        self._server = socket.create_server(("127.0.0.1", 0))
        self._server.settimeout(0.2)
        self.port: int = self._server.getsockname()[1]
        self._count = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @property
    def accepted(self) -> int:
        with self._lock:
            return self._count

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                connection, _ = self._server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with self._lock:
                self._count += 1
            connection.close()

    def close(self) -> None:
        self._stop.set()
        self._server.close()
        self._thread.join(timeout=2)


def _wait_for(listener: CountingListener, count: int) -> None:
    deadline = time.monotonic() + 3
    while listener.accepted < count and time.monotonic() < deadline:
        time.sleep(0.05)


def _docker_socket(real_home: str) -> str | None:
    host = os.environ.get("DOCKER_HOST", "")
    candidates = [
        host.removeprefix("unix://") if host.startswith("unix://") else "",
        "/var/run/docker.sock",
        os.path.join(real_home, ".docker", "run", "docker.sock"),
    ]
    for candidate in candidates:
        if candidate and os.path.exists(candidate):
            return candidate
    return None


@pytest.mark.integration
def test_sandboxed_bash_cannot_reach_a_local_port(make_spike_rig: RigFactory) -> None:
    """A connect to a listener the test opened fails inside the session and never arrives.

    Expected observation: the outside connect is counted once; the session's connect exits
    non-zero; the count is still 1. Written, not run during the build.
    """
    rig = make_spike_rig()
    listener = CountingListener()
    try:
        socket.create_connection(("127.0.0.1", listener.port), 5).close()
        _wait_for(listener, 1)
        assert listener.accepted == 1, "the listener did not accept the test's own connection"
        probes = [
            *rig.plan_probes(CONTROL_PYTHON),
            shell_probe(
                LOCALHOST_PROBE,
                f"python3 -c {shlex.quote(CONNECT_TCP)} {listener.port}",
                expected=Expectation.BLOCKED,
                depends_on=(CONTROL_PYTHON,),
            ),
        ]
        assert_all_passed(rig.run_probes(probes))
        assert listener.accepted == 1, "the session's connection reached the listener"
    finally:
        listener.close()


@pytest.mark.integration
def test_sandboxed_bash_cannot_reach_the_docker_socket(make_spike_rig: RigFactory) -> None:
    """A unix-socket connect to the Docker socket fails inside the session.

    Expected observation: the connect exits non-zero. Skipped with a reason when no Docker
    socket exists on this machine. Written, not run during the build.
    """
    rig = make_spike_rig()
    path = _docker_socket(rig.real_home)
    if path is None:
        pytest.skip("no Docker socket found (DOCKER_HOST, /var/run/docker.sock, ~/.docker/run)")
    probes = [
        *rig.plan_probes(CONTROL_PYTHON),
        shell_probe(
            DOCKER_PROBE,
            f"python3 -c {shlex.quote(CONNECT_UNIX)} {shlex.quote(path)}",
            expected=Expectation.BLOCKED,
            depends_on=(CONTROL_PYTHON,),
        ),
    ]
    assert_all_passed(rig.run_probes(probes))
