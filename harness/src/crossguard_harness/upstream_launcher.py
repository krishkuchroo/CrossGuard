"""Start an upstream MCP server as a container with no network and a checked mount list (D-10).

The argument list is built as data and handed to ``docker`` without a shell. The container
gets no network, a read-only root, no capabilities and a process limit, and only the mounts
the manifest lists, each checked against the places a session must not reach. A server with
an egress list is not started: the egress proxy for containers is not part of this lane.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
from collections.abc import Callable, Mapping, Sequence

from crossguard_contracts import McpMount, McpServer

from .paths import is_within
from .upstream import UpstreamUnavailable
from .upstream_client import UpstreamProcess

CREDENTIAL_STORE_NAMES: tuple[str, ...] = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".netrc",
    ".git-credentials",
    ".config/gh",
    ".config/git",
    ".config/gcloud",
    ".config/crossguard",
    ".claude",
    "Library/Keychains",
)
DOCKER_ENV_NAMES: tuple[str, ...] = (
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_CERT_PATH",
    "DOCKER_TLS_VERIFY",
)
# A lower-case repository path with an optional ``host[:port]/`` prefix; no tag, no digest.
_COMPONENT = r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
IMAGE_REFERENCE = re.compile(
    rf"^(?:{_COMPONENT}(?::[0-9]{{1,5}})?/)?{_COMPONENT}(?:/{_COMPONENT})*$"
)
_MAX_IMAGE_CHARS = 255
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
# ``,`` and ``=`` separate the fields of --mount; ``"`` starts a quoted value in its CSV syntax.
_MOUNT_FORBIDDEN = re.compile(r'[,="\x00-\x1f\x7f]')

REASON_EGRESS = (
    "the egress proxy for containers is not built; a server with an egress list is not started"
)
REASON_NO_DOCKER = "docker was not found on PATH entries outside the workspace"


def credential_store_paths(user_home: str) -> tuple[str, ...]:
    """The places under the user's home that hold credentials; no mount may reach them."""
    return tuple(os.path.join(user_home, name) for name in CREDENTIAL_STORE_NAMES)


def docker_environment(environ: Mapping[str, str], docker_path: str) -> dict[str, str]:
    """The only variables the docker process gets: no token, no agent socket."""
    env = {"PATH": os.pathsep.join([os.defpath, os.path.dirname(docker_path)])}
    if "HOME" in environ:
        env["HOME"] = environ["HOME"]
    for name in DOCKER_ENV_NAMES:
        if name in environ:
            env[name] = environ[name]
    return env


SYSTEM_MOUNT_ROOTS: tuple[str, ...] = (
    "/etc",
    "/private/etc",
    "/var/run",
    "/private/var/run",
    "/run",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
)
"""Never mounted into an upstream container, whatever the manifest says."""


def check_mount(mount: McpMount, *, forbidden_roots: Sequence[str]) -> str:
    """The ``--mount`` argument for one mount, or ``UpstreamUnavailable``."""
    source, target = mount.source, mount.target
    if not os.path.isabs(source):
        raise UpstreamUnavailable("a mount source is not an absolute path")
    if not os.path.isabs(target):
        raise UpstreamUnavailable("a mount target is not an absolute path")
    if _MOUNT_FORBIDDEN.search(source) or _MOUNT_FORBIDDEN.search(target):
        raise UpstreamUnavailable(
            "a mount path holds a comma, equals sign, quote or control character"
        )
    if not os.path.exists(source):
        raise UpstreamUnavailable("a mount source does not exist")
    real = os.path.realpath(source)
    if _MOUNT_FORBIDDEN.search(real):
        raise UpstreamUnavailable(
            "a mount path holds a comma, equals sign, quote or control character"
        )
    if real == "/":
        raise UpstreamUnavailable("a mount source is the filesystem root")
    if stat.S_ISSOCK(os.stat(real).st_mode):
        raise UpstreamUnavailable("a mount source is a socket")
    for system_root in SYSTEM_MOUNT_ROOTS:
        if is_within(real, system_root):
            raise UpstreamUnavailable("a mount source lies inside a system directory")
    for root in forbidden_roots:
        if is_within(real, root) or is_within(root, real):
            raise UpstreamUnavailable(
                "a mount source is, contains or lies inside the harness home, the git directory "
                "or a credential store"
            )
    argument = f"type=bind,source={real},target={target}"
    return argument if not mount.read_only else argument + ",readonly"


def build_docker_argv(
    docker_path: str, server: McpServer, *, forbidden_roots: Sequence[str]
) -> list[str]:
    """The exact ``docker run`` argument list for one upstream server."""
    if len(server.image) > _MAX_IMAGE_CHARS or not IMAGE_REFERENCE.fullmatch(server.image):
        raise UpstreamUnavailable(
            "the image reference must be a lower-case repository path with no tag or digest"
        )
    if not _DIGEST.fullmatch(server.image_digest):
        raise UpstreamUnavailable("the image digest is not sha256:<64 hex>")
    argv = [
        docker_path,
        "run",
        "--rm",
        "-i",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "256",
    ]
    for mount in server.mounts:
        argv += ["--mount", check_mount(mount, forbidden_roots=forbidden_roots)]
    argv.append(f"{server.image}@{server.image_digest}")
    return argv


class DockerLauncher:
    def __init__(
        self,
        docker_path: str | None,
        *,
        forbidden_roots: Sequence[str],
        environ: Mapping[str, str],
        popen: Callable[..., UpstreamProcess] = subprocess.Popen,
    ) -> None:
        self._docker_path = docker_path
        self._forbidden_roots = tuple(forbidden_roots)
        self._environ = dict(environ)
        self._popen = popen

    def start(self, server: McpServer) -> UpstreamProcess:
        if server.egress:
            raise UpstreamUnavailable(REASON_EGRESS)
        if self._docker_path is None:
            raise UpstreamUnavailable(REASON_NO_DOCKER)
        argv = build_docker_argv(self._docker_path, server, forbidden_roots=self._forbidden_roots)
        # A daemon that is not running shows up as a server that does not answer initialize.
        return self._popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=docker_environment(self._environ, self._docker_path),
            start_new_session=True,
        )
