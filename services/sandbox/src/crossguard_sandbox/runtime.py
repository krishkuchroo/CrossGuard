"""The container runtime seam: two fixed operations over the Docker CLI.

Holding the Docker socket is a privileged capability, and it is a stated trade-off here: whoever
can make the Docker daemon run a container can, in effect, act as root on that host. The
launcher is the only component that imports this module (a test in the client plan checks it),
it exposes exactly two operations, and every argument list the daemon sees is built by the pure
functions below from validated values. No request field reaches a flag, an image name, a tag, a
mount, an environment variable, a command or a Dockerfile line. Nothing here is described as
secure; it is a narrow, reviewable surface, and the residuals are recorded in the plan's threat
model: the build runs with network access and installs dependencies, holds no secret, and runs
only for pull requests the pipeline found eligible.

Anchored patterns are matched with ``fullmatch``; a value that does not match raises
``ValueError`` before any argument list exists.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import secrets
import subprocess
import tempfile
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Final, Protocol

from .config import NETWORK_NAME, RESERVED_NETWORKS, RunLimits

_LOG = logging.getLogger("crossguard_sandbox.runtime")

IMAGE_ID: Final = re.compile(r"^sha256:[0-9a-f]{64}$")
TAG: Final = re.compile(r"^crossguard-target:[0-9a-f]{32}$")
NAME: Final = re.compile(r"^crossguard-run-[0-9a-f]{32}$")

# The runner entry point inside every image the launcher builds (see ``dockerfile.py``).
RUNNER_PATH: Final = "/opt/crossguard/runner.py"


@dataclass(frozen=True)
class RunOutput:
    """What a run produced. ``stdout`` is capped at ``limits.max_output_bytes``."""

    exit_code: int
    stdout: bytes
    timed_out: bool


class ContainerRuntime(Protocol):
    """The only two operations the launcher can perform."""

    def build(self, context_tar: bytes, *, tag: str) -> str:
        """Build the image from the tar and return its id (``sha256:<64 hex>``)."""
        ...

    def run(self, image_id: str, *, stdin: bytes, network: str, limits: RunLimits) -> RunOutput:
        """Run the image once with ``stdin`` and the fixed limits."""
        ...


def _check(pattern: re.Pattern[str], value: str, what: str) -> None:
    if pattern.fullmatch(value) is None:
        raise ValueError(f"{what} does not match the allowed pattern")


def _check_docker(docker: str) -> None:
    if not docker or docker.startswith("-") or "\x00" in docker:
        raise ValueError("docker path is not usable")


def _check_network(network: str) -> None:
    if network == "none":
        return
    if NETWORK_NAME.fullmatch(network) is None or network in RESERVED_NETWORKS:
        raise ValueError("network does not match the allowed pattern")


def run_argv(
    *, docker: str, image_id: str, name: str, network: str, limits: RunLimits
) -> list[str]:
    """The one argument list a run uses. Every flag here is fixed or comes from configuration."""
    _check_docker(docker)
    _check(IMAGE_ID, image_id, "image id")
    _check(NAME, name, "container name")
    _check_network(network)
    memory = f"{limits.memory_mb}m"
    return [
        docker,
        "run",
        "--rm",
        "--name",
        name,
        "--network",
        network,
        "--read-only",
        "--user",
        "65534:65534",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        str(limits.pids),
        "--memory",
        memory,
        "--memory-swap",
        memory,
        "--cpus",
        str(limits.cpus),
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=64m",
        "--tmpfs",
        f"/work:rw,exec,nosuid,nodev,size={limits.work_mb}m,uid=65534,gid=65534",
        "--workdir",
        "/work",
        "--interactive",
        "--entrypoint",
        "python",
        image_id,
        "-I",
        RUNNER_PATH,
    ]


def build_argv(*, docker: str, tag: str) -> list[str]:
    """The one argument list a build uses; the context tar goes on standard input."""
    _check_docker(docker)
    _check(TAG, tag, "image tag")
    return [
        docker,
        "build",
        "--quiet",
        "--network",
        "default",
        "--pull=false",
        "--no-cache=false",
        "--label",
        f"crossguard.run={tag.split(':', 1)[1]}",
        "--tag",
        tag,
        "-",
    ]


def kill_argv(*, docker: str, name: str) -> list[str]:
    """The only other Docker call: stop a run that outlived its time or output budget."""
    _check_docker(docker)
    _check(NAME, name, "container name")
    return [docker, "kill", name]


def child_env(environ: Mapping[str, str], *, build: bool, home: str) -> dict[str, str]:
    """The environment of a Docker child: ``PATH``, ``DOCKER_HOST`` when set, and a launcher-owned
    empty directory as ``HOME`` and ``DOCKER_CONFIG`` (so no credential or context is read from
    the operator's home). ``DOCKER_BUILDKIT=1`` is added for a build. Nothing else passes."""
    env = {"HOME": home, "DOCKER_CONFIG": home}
    for key in ("PATH", "DOCKER_HOST"):
        value = environ.get(key)
        if value is not None:
            env[key] = value
    if build:
        env["DOCKER_BUILDKIT"] = "1"
    return env


def _new_name() -> str:
    return f"crossguard-run-{secrets.token_hex(16)}"


def _feed(pipe: IO[bytes], data: bytes) -> None:
    """Write the job to the child's standard input, then close it. A child that exits early
    breaks the pipe; that is the run's problem, not this thread's."""
    try:
        try:
            pipe.write(data)
        finally:
            pipe.close()
    except (OSError, ValueError):
        pass


def _drain(pipe: IO[bytes], counter: list[int]) -> None:
    """Read and discard the child's standard error, counting only its size."""
    try:
        while True:
            chunk = pipe.read(65536)
            if not chunk:
                return
            counter[0] += len(chunk)
    except (OSError, ValueError):
        return


class _RunState:
    def __init__(self) -> None:
        self.timed_out = False


class DockerCliRuntime:
    """``ContainerRuntime`` over the Docker command line.

    Every child is started from a list built by ``build_argv``, ``run_argv`` or ``kill_argv``
    with ``shell=False`` and the environment from ``child_env``. Standard error of every child
    is captured and discarded: it is never returned to a caller or logged; on failure only the
    exit code and the number of bytes are logged. Holding the socket is a privileged
    capability and a stated trade-off (see the module docstring).
    """

    def __init__(
        self,
        docker_path: str,
        *,
        limits: RunLimits,
        environ: Mapping[str, str] = os.environ,
        kill_grace_seconds: float = 10.0,
        name_factory: Callable[[], str] = _new_name,
        home: Path | None = None,
    ) -> None:
        self._docker = docker_path
        self._limits = limits
        self._environ = dict(environ)
        self._grace = kill_grace_seconds
        self._name_factory = name_factory
        self._home = (
            str(home) if home is not None else tempfile.mkdtemp(prefix="crossguard-docker-")
        )

    def build(self, context_tar: bytes, *, tag: str) -> str:
        argv = build_argv(docker=self._docker, tag=tag)
        try:
            done = subprocess.run(
                argv,
                input=context_tar,
                capture_output=True,
                env=child_env(self._environ, build=True, home=self._home),
                timeout=self._limits.timeout_seconds,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise RuntimeError("docker build timed out") from None
        except OSError:
            raise RuntimeError("docker could not be started") from None
        if done.returncode != 0:
            _LOG.warning(
                "docker build failed exit_code=%d stderr_bytes=%d",
                done.returncode,
                len(done.stderr),
            )
            raise RuntimeError(f"docker build exited with code {done.returncode}")
        lines = [line for line in done.stdout.decode("utf-8", errors="replace").split("\n") if line]
        image_id = lines[-1].strip() if lines else ""
        if IMAGE_ID.fullmatch(image_id) is None:
            raise RuntimeError("docker build did not return an image id")
        return image_id

    def _stop(self, proc: subprocess.Popen[bytes], name: str) -> None:
        """Kill the container by its launcher-chosen name, then the CLI process if it lingers."""
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            subprocess.run(
                kill_argv(docker=self._docker, name=name),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=child_env(self._environ, build=False, home=self._home),
                timeout=10,
                shell=False,
                check=False,
            )
        try:
            proc.wait(timeout=self._grace)
        except subprocess.TimeoutExpired:
            proc.kill()

    def _on_timeout(self, proc: subprocess.Popen[bytes], name: str, state: _RunState) -> None:
        state.timed_out = True
        self._stop(proc, name)

    def run(self, image_id: str, *, stdin: bytes, network: str, limits: RunLimits) -> RunOutput:
        name = self._name_factory()
        argv = run_argv(
            docker=self._docker, image_id=image_id, name=name, network=network, limits=limits
        )
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=child_env(self._environ, build=False, home=self._home),
                shell=False,
            )
        except OSError:
            raise RuntimeError("docker could not be started") from None
        if proc.stdin is None or proc.stdout is None or proc.stderr is None:
            proc.kill()
            raise RuntimeError("docker pipes were not created")
        stderr_bytes = [0]
        state = _RunState()
        feeder = threading.Thread(target=_feed, args=(proc.stdin, stdin), daemon=True)
        drainer = threading.Thread(target=_drain, args=(proc.stderr, stderr_bytes), daemon=True)
        timer = threading.Timer(limits.timeout_seconds, self._on_timeout, args=(proc, name, state))
        timer.daemon = True
        feeder.start()
        drainer.start()
        timer.start()
        captured = bytearray()
        capped = False
        try:
            while True:
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                room = limits.max_output_bytes - len(captured)
                if len(chunk) > room:
                    captured.extend(chunk[:room])
                    capped = True
                    break
                captured.extend(chunk)
            if capped:
                self._stop(proc, name)
            try:
                proc.wait(timeout=self._grace)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            timer.join()
            proc.stdout.close()
            drainer.join(timeout=2.0)
            feeder.join(timeout=2.0)
        returncode = proc.returncode
        if returncode < 0:
            returncode = 128 - returncode
        if (state.timed_out or capped) and returncode == 0:
            returncode = 137
        _LOG.info(
            "docker run finished exit_code=%d stderr_bytes=%d timed_out=%s capped=%s",
            returncode,
            stderr_bytes[0],
            state.timed_out,
            capped,
        )
        return RunOutput(returncode, bytes(captured), state.timed_out)
