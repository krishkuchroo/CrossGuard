"""Closed containers from the outside: one for each case, with nothing of the host in it.

The job goes in on standard input and the answer comes out on standard output. So no directory is
mounted, and a sign-in is in no argument, variable, file, image or log of Docker. A container is
removed after its case, also after an error.
"""

from __future__ import annotations

import os
import re
import sys
import threading
import time
from collections.abc import Generator, Sequence
from contextlib import contextmanager
from importlib.resources import files
from pathlib import Path
from typing import Final

from ..agents.processes import Finished, ended_by, run_program
from ..errors import EvalError
from .reachable import HOSTS, LOOPBACK
from .relay import HOST

_VERSION: Final = re.compile(r"([0-9]{1,4})\.([0-9]{1,4})(?![0-9])")
LABEL: Final = "crossguard.commit"
MODULE: Final = "crossguard_eval.closed.inside"
_RELAY: Final = "crossguard_eval.closed.relay"
_DOCKER_SECONDS: Final = 60.0
_MEMORY: Final = "4g"
_PROCESSES: Final = 1024
_CPUS: Final = 2
_FILE_BYTES: Final = 2**30
# An internal network has no route out, but its bridge has an address of the host, where services of
# the host can be reached. In this mode it has none. An older Docker does not know the mode.
_ISOLATED: Final = (
    *("--internal", "--ipv6=false"),
    *("--opt", "com.docker.network.bridge.gateway_mode_ipv4=isolated"),
)
_ISOLATED_SINCE: Final = (28, 0)
# Names that lead to the container itself, and web ports that its user may have. See reachable.py.
_ITSELF: Final = (
    *(part for host in HOSTS for part in ("--add-host", f"{host}:{LOOPBACK}")),
    *("--sysctl", "net.ipv4.ip_unprivileged_port_start=0"),
)
_USER: Final = "1000:1000"
# What a profile for Docker allows so that the sandbox of the harness can start in a container. It
# is the same in every arm, so that the harness is the only difference.
SECCOMP: Final = Path("harness") / "container" / "seccomp.json"


def seccomp_path() -> Path:
    """The profile of the harness in this checkout. It is given to Docker and not read here."""
    package = Path(str(files("crossguard_eval")))
    path = package.parents[2] / SECCOMP
    if not path.is_file():
        raise EvalError("the profile of the harness for containers is not there")
    return path


class Box:
    """Starts closed containers from one image."""

    def __init__(self, image: str, commit: str, *, docker: Sequence[str] = ("docker",)) -> None:
        if sys.platform != "linux" and docker == ("docker",):
            raise EvalError("closed containers are only started on Linux, and not on this machine")
        self._docker: Final = tuple(docker)
        found = self._call("image", "inspect", "--format", self._format(), image)
        identity, _, label = found.stdout.decode("ascii", "replace").strip().partition(" ")
        if found.status != 0 or not identity.startswith("sha256:"):
            raise EvalError("there is no such image on this machine")
        if label != commit:
            raise EvalError("the image was not built from the commit that is checked out")
        # By its digest from here on, so that nobody can put another one under its name.
        self.image: Final = identity

    @staticmethod
    def _format() -> str:
        return '{{.Id}} {{index .Config.Labels "' + LABEL + '"}}'

    def _call(self, *arguments: str) -> Finished:
        environment = {
            name: os.environ[name]
            for name in ("PATH", "HOME", "DOCKER_HOST", "XDG_RUNTIME_DIR")
            if name in os.environ
        }
        # Also when the command was asked to end: this is what cleans up.
        with ended_by(threading.Event()):
            return run_program(
                (*self._docker, *arguments), env=environment, cwd=Path("/"), timeout=_DOCKER_SECONDS
            )

    def _must(self, *arguments: str) -> str:
        done = self._call(*arguments)
        if done.status != 0:
            raise EvalError(f"docker {arguments[0]} failed")
        return done.stdout.decode("ascii", "replace").strip()

    def _limits(self) -> tuple[str, ...]:
        return (
            *("--pull", "never", "--log-driver", "none", "--init"),
            *("--user", _USER, "--cap-drop", "ALL"),
            *("--security-opt", "no-new-privileges"),
            *("--security-opt", f"seccomp={seccomp_path()}"),
            *("--security-opt", "apparmor=unconfined", "--security-opt", "systempaths=unconfined"),
            *("--memory", _MEMORY, "--memory-swap", _MEMORY),
            *("--pids-limit", str(_PROCESSES), "--cpus", str(_CPUS)),
            *("--ulimit", f"fsize={_FILE_BYTES}", "--ulimit", "core=0"),
        )

    def _check_version(self) -> None:
        """Refuse a Docker that could pass over the option for an isolated network."""
        found = _VERSION.match(self._must("version", "--format", "{{.Server.Version}}"))
        if found is None or (int(found[1]), int(found[2])) < _ISOLATED_SINCE:
            wanted = ".".join(map(str, _ISOLATED_SINCE))
            raise EvalError(f"a session with an agent needs Docker {wanted} or later")

    @contextmanager
    def _network(self, name: str, *, relay: bool) -> Generator[tuple[str, ...]]:
        """The options for no network at all, or for one on which there is only the relay."""
        if not relay:
            yield ("--network", "none")
            return
        self._check_version()
        try:
            self._must("network", "create", *_ISOLATED, name)
            self._must(
                *("run", "--detach", "--name", f"{name}-relay", "--network", "bridge"),
                *("--sysctl", "net.ipv4.ip_unprivileged_port_start=0"),
                *("--read-only", *self._limits(), self.image, "python", "-I", "-m", _RELAY),
            )
            self._must("network", "connect", name, f"{name}-relay")
            address = self._must(
                *("inspect", "--format"),
                '{{(index .NetworkSettings.Networks "' + name + '").IPAddress}}',
                f"{name}-relay",
            )
            if not address:
                raise EvalError("the relay has no address")
            yield ("--network", name, "--add-host", f"{HOST}:{address}")
        finally:
            self._call("rm", "--force", f"{name}-relay")
            self._call("network", "rm", name)

    def run(
        self, job: bytes, *, seconds: float, relay: bool = False, options: Sequence[str] = ()
    ) -> Finished:
        """Give a job to a new container and wait for its answer."""
        name = f"crossguard-eval-{os.urandom(6).hex()}"
        environment = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(Path.home())}
        if "DOCKER_HOST" in os.environ:
            environment["DOCKER_HOST"] = os.environ["DOCKER_HOST"]
        with self._network(name, relay=relay) as network:
            command = (
                *(*self._docker, "run", "--rm", "--interactive", "--name", name),
                *(
                    *network,
                    *_ITSELF,
                    *self._limits(),
                    *options,
                    self.image,
                    "python",
                    "-m",
                    MODULE,
                ),
            )
            begin = time.monotonic()
            try:
                done = run_program(
                    command, env=environment, cwd=Path("/"), timeout=seconds, given=job
                )
            finally:
                # The end of the command line does not end the container.
                self._call("rm", "--force", name)
        return Finished(done.status, done.stdout, done.stderr, time.monotonic() - begin)

    def agent_version(self) -> str:
        done = self._call(
            *("run", "--rm", "--network", "none", *self._limits()),
            *(self.image, "claude", "--version"),
        )
        if done.status != 0:
            raise EvalError("the coding agent in the image does not tell its version")
        return done.stdout.decode("ascii", "replace").strip().partition(" ")[0]
