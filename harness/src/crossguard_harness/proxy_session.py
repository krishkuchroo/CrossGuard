"""Wiring for the MCP proxy in one session: its configuration, its registration and its child.

``prepare_proxy_session`` writes ``proxy.json``. ``proxy_registration`` is the ``mcp.json`` the
session gets: one server, ``crossguard``, whose command is the relay. The relay has an empty
environment entry and holds nothing; the credentials go to the proxy child alone, through
``proxy_environment`` (D-03). ``ProxyService`` runs the proxy as a ``SessionService``: it
returns only once ``proxy.sock`` accepts a connection, so a session never starts without it.

The proxy status file is written by the proxy after it has started its upstream servers. The
launcher prints a report from it; only names that fit the manifest's patterns and short ASCII
reasons are printed, so no upstream-controlled text reaches the terminal.
"""

from __future__ import annotations

import os
import re
import signal
import socket
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, TextIO

from pydantic import ValidationError

from crossguard_contracts import Manifest

from .base import HarnessError, HarnessModel
from .install import SessionDir
from .own_git import GitPlace
from .profile import select_profile
from .proxy_config import ProxyConfig, write_proxy_config
from .proxy_relay import PROXY_SOCKET_NAME
from .terminal import say
from .upstream import SERVER_NAME, TOOL_NAME, UPSTREAM_START_TIMEOUT_SECONDS

PROXY_MODULE = "crossguard_harness.proxy"
RELAY_MODULE = "crossguard_harness.proxy_relay"
PROXY_SERVER_NAME = "crossguard"
PROXY_STATUS_NAME = "proxy-status.json"
PROXY_LOG_NAME = "proxy.log"
PROXY_START_TIMEOUT_SECONDS = 10.0
PROXY_STOP_TIMEOUT_SECONDS = 5.0
PROXY_SOCKET_PATH_LIMIT = 103
STATUS_MAX_BYTES = 1_048_576
PROXY_ENV_NAMES: tuple[str, ...] = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "SSH_AUTH_SOCK",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_HOST",
    "GH_CONFIG_DIR",
    "XDG_CONFIG_HOME",
    "GIT_SSH_COMMAND",
    "GIT_SSH",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_CERT_PATH",
    "DOCKER_TLS_VERIFY",
)

_POLL_SECONDS = 0.05
_REPORT_PREFIX = "crossguard harness run: MCP proxy: "
_REASON = re.compile(r"^[ -~]{1,200}$")


def proxy_registration(python: str, session_dir: str) -> dict[str, object]:
    """The session's ``mcp.json``: the relay as the only server, with an empty environment.

    ``-I`` keeps the workspace off ``sys.path``; ``env`` is empty so the relay starts without
    anything the session environment holds, and the relay reads none of it.
    """
    return {
        "mcpServers": {
            PROXY_SERVER_NAME: {
                "type": "stdio",
                "command": python,
                "args": ["-I", "-m", RELAY_MODULE, "--session-dir", session_dir],
                "env": {},
            }
        }
    }


def proxy_registration_shape() -> dict[str, object]:
    """The registration without session-specific values; an input of the sandbox digest."""
    return proxy_registration("<python>", "<session-dir>")


def proxy_environment(environ: Mapping[str, str]) -> dict[str, str]:
    """The proxy child's environment: only listed names, the credentials among them (D-03)."""
    return {name: environ[name] for name in PROXY_ENV_NAMES if name in environ}


def prepare_proxy_session(
    *,
    session: SessionDir,
    workspace: str,
    manifest: Manifest,
    manifest_digest: str,
    profile_name: str,
    root_session: str,
    user_home: str,
    harness_home: str,
    git_dir: str,
    git_common_dir: str,
    git_path: str | None,
    gitleaks_path: str | None,
    gh_path: str | None,
    docker_path: str | None,
    git_place: GitPlace | None,
) -> ProxyConfig:
    """Write ``proxy.json`` into the session directory and return what it holds."""
    session_dir = os.path.realpath(session.path)
    socket_path = os.path.join(session_dir, PROXY_SOCKET_NAME)
    size = len(os.fsencode(socket_path))
    if size > PROXY_SOCKET_PATH_LIMIT:
        raise HarnessError(
            f"proxy.sock path would be {size} bytes; the limit is {PROXY_SOCKET_PATH_LIMIT}",
            remedy="set CROSSGUARD_HOME to a shorter absolute path",
        )
    agent = select_profile(manifest, profile_name)
    config = ProxyConfig(
        config_version=1,
        session_dir=session_dir,
        workspace_root=workspace,
        user_home=user_home,
        harness_home=harness_home,
        git_dir=git_dir,
        git_common_dir=git_common_dir,
        root_session=root_session,
        profile=profile_name,
        manifest_digest=manifest_digest,
        pdp_socket_path=session.socket_path,
        git_path=git_path,
        git_place=git_place,
        gitleaks_path=gitleaks_path,
        gh_path=gh_path,
        docker_path=docker_path,
        protected_files=tuple(manifest.effective_protected_files()),
        human_approval_paths=tuple(manifest.human_approval_paths),
        secret_paths=tuple(manifest.secret_paths),
        mcp_servers=tuple(agent.mcp_servers),
    )
    write_proxy_config(config)
    return config


class _Unavailable(HarnessModel):
    server: str
    reason: str


class _Refused(HarnessModel):
    server: str
    tool: str
    reason: str


REASON_LABELS: Mapping[str, str] = {
    "the server name is not allowed": "name_not_allowed",
    "a server of that name is already configured": "duplicate_name",
    "the server process could not be started": "process_not_started",
    "the server did not answer initialize": "no_answer_to_initialize",
    "the server did not answer tools/list": "no_answer_to_tools_list",
    "too many tools": "too_many_tools",
    "docker was not found on PATH entries outside the workspace": "docker_not_found",
    "the image reference must be a lower-case repository path with no tag or digest": (
        "image_invalid"
    ),
    "the image digest is not sha256:<64 hex>": "image_invalid",
    "the egress proxy for containers is not built; a server with an egress list is not started": (
        "egress_not_supported"
    ),
    "descriptor hash mismatch": "pin_mismatch",
    "not offered by the server": "not_offered_by_server",
    "invalid name": "tool_name_invalid",
    "duplicate tool name": "tool_name_duplicate",
    "invalid input schema": "input_schema_invalid",
}
"""Labels for the fixed reasons in ``proxy-status.json``."""


class ProxyStatus(HarnessModel):
    """What the proxy tells the launcher once it listens; manifest names and fixed reasons."""

    git_tools: tuple[str, ...]
    upstream_tools: tuple[str, ...]
    started: tuple[str, ...] = ()
    unavailable: tuple[_Unavailable, ...]
    refused: tuple[_Refused, ...]
    unlisted_tools: dict[str, int]


def read_status(session_dir: str) -> ProxyStatus | None:
    """The status file, or None when it is absent, a symlink, oversized or does not validate."""
    path = os.path.join(session_dir, PROXY_STATUS_NAME)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(STATUS_MAX_BYTES + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(data) > STATUS_MAX_BYTES:
        return None
    try:
        return ProxyStatus.model_validate_json(data)
    except (ValueError, ValidationError):
        return None


def _label(reason: str) -> str:
    """The fixed label of a reason the proxy wrote; ``other`` for one that has none."""
    return "mount_refused" if reason.startswith("a mount ") else REASON_LABELS.get(reason, "other")


def server_states(session_dir: str) -> list[dict[str, object]] | None:
    """Each declared MCP server: started or not, and what became of its tools. None: not known."""
    status = read_status(session_dir)
    if status is None:
        return None
    states: list[dict[str, object]] = [
        {
            "name": name,
            "started": True,
            "reason": None,
            "tools": sorted(
                tool.partition("__")[2]
                for tool in status.upstream_tools
                if tool.partition("__")[0] == name
            ),
            "tools_not_offered": {
                entry.tool: _label(entry.reason) for entry in status.refused if entry.server == name
            },
        }
        for name in status.started
    ]
    return states + [
        {
            "name": entry.server,
            "started": False,
            "reason": _label(entry.reason),
            "tools": [],
            "tools_not_offered": {},
        }
        for entry in status.unavailable
    ]


def print_status_report(session_dir: str, stream: TextIO) -> None:
    """One line per unavailable server and per refused tool; names are pattern-checked."""
    status = read_status(session_dir)
    if status is None:
        say(f"{_REPORT_PREFIX}status file not readable", stream)
        return
    for entry in status.unavailable:
        if SERVER_NAME.fullmatch(entry.server) and _REASON.fullmatch(entry.reason):
            say(f"{_REPORT_PREFIX}server {entry.server} unavailable: {entry.reason}", stream)
    for refused in status.refused:
        if (
            SERVER_NAME.fullmatch(refused.server)
            and TOOL_NAME.fullmatch(refused.tool)
            and _REASON.fullmatch(refused.reason)
        ):
            say(
                f"{_REPORT_PREFIX}tool {refused.tool} of server {refused.server} "
                f"refused: {refused.reason}",
                stream,
            )


@dataclass(frozen=True)
class ProxyServiceSpec:
    python: str
    session_dir: str
    socket_path: str
    upstream_servers: int
    environ: Mapping[str, str] = field(repr=False)


class ProxyService:
    """The MCP proxy as a child process of the launcher."""

    name = "MCP proxy"

    def __init__(
        self,
        spec: ProxyServiceSpec,
        *,
        start_timeout: float | None = None,
        stop_timeout: float = PROXY_STOP_TIMEOUT_SECONDS,
        popen: Callable[..., Any] = subprocess.Popen,
        stderr: TextIO | None = None,
    ) -> None:
        self._spec = spec
        self._start_timeout = (
            start_timeout
            if start_timeout is not None
            else PROXY_START_TIMEOUT_SECONDS
            + UPSTREAM_START_TIMEOUT_SECONDS * spec.upstream_servers
        )
        self._stop_timeout = stop_timeout
        self._popen = popen
        self._stderr = stderr if stderr is not None else sys.stderr
        self._child: Any = None

    @classmethod
    def from_spec(cls, spec: ProxyServiceSpec) -> ProxyService:
        return cls(spec)

    @property
    def log_path(self) -> str:
        return os.path.join(self._spec.session_dir, PROXY_LOG_NAME)

    def _accepts(self) -> bool:
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.5)
        try:
            probe.connect(self._spec.socket_path)
        except OSError:
            return False
        finally:
            probe.close()
        return True

    def _terminate(self) -> None:
        child = self._child
        if child is None or child.poll() is not None:
            return
        child.send_signal(signal.SIGTERM)
        try:
            child.wait(timeout=self._stop_timeout)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()

    def start(self) -> None:
        spec = self._spec
        fd = os.open(
            self.log_path,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,
            0o600,
        )
        try:
            with os.fdopen(fd, "ab", closefd=False) as log:
                self._child = self._popen(
                    [spec.python, "-I", "-m", PROXY_MODULE, "--session-dir", spec.session_dir],
                    cwd=spec.session_dir,
                    env=proxy_environment(spec.environ),
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=log,
                    start_new_session=True,
                )
        except OSError as error:
            raise HarnessError(
                f"the MCP proxy could not be started: {error.strerror}",
                remedy="check that the interpreter named for the hook and the proxy can run",
            ) from error
        finally:
            os.close(fd)
        child = self._child
        deadline = time.monotonic() + self._start_timeout
        while True:
            status = child.poll()
            if status is not None:
                raise HarnessError(
                    f"the MCP proxy exited with status {status} before it listened; "
                    f"see {self.log_path}",
                    remedy="fix the cause shown in proxy.log, then run again",
                )
            if self._accepts():
                print_status_report(spec.session_dir, self._stderr)
                return
            if time.monotonic() >= deadline:
                self._terminate()
                raise HarnessError(
                    f"the MCP proxy did not listen within {self._start_timeout:g} s; "
                    f"see {self.log_path}",
                    remedy="fix the cause shown in proxy.log, then run again",
                )
            time.sleep(_POLL_SECONDS)

    def stop(self) -> None:
        self._terminate()


__all__ = [
    "PROXY_ENV_NAMES",
    "PROXY_LOG_NAME",
    "PROXY_MODULE",
    "PROXY_SERVER_NAME",
    "PROXY_SOCKET_NAME",
    "PROXY_SOCKET_PATH_LIMIT",
    "PROXY_START_TIMEOUT_SECONDS",
    "PROXY_STATUS_NAME",
    "PROXY_STOP_TIMEOUT_SECONDS",
    "RELAY_MODULE",
    "ProxyService",
    "ProxyServiceSpec",
    "ProxyStatus",
    "prepare_proxy_session",
    "print_status_report",
    "proxy_environment",
    "proxy_registration",
    "proxy_registration_shape",
    "read_status",
]
