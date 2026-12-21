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

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Protocol

from .config import NETWORK_NAME, RESERVED_NETWORKS, RunLimits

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
