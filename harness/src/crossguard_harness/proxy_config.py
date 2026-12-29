"""The proxy's configuration: ``proxy.json`` in the session directory.

The launcher writes this file before the proxy starts. The proxy reads it once. It is read
without following a symlink, is size-bounded, must validate, and must name the session
directory it is read from, so a copy placed in another session's directory is refused.
"""

from __future__ import annotations

import json
import os
import stat
from typing import Annotated, Literal, Self

from pydantic import Field, ValidationError, model_validator

from crossguard_contracts import McpServer

from .base import HarnessError, HarnessModel
from .own_git import GitPlace
from .paths import write_private_file

PROXY_CONFIG_NAME = "proxy.json"
CONFIG_MAX_BYTES = 1_048_576
DEFAULT_CALL_TIMEOUT_SECONDS = 30.0
MAX_CALL_TIMEOUT_SECONDS = 300.0

_Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
_Token = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
_Name = Annotated[str, Field(min_length=1)]

_REQUIRED_PATHS = (
    "session_dir",
    "workspace_root",
    "user_home",
    "harness_home",
    "git_dir",
    "git_common_dir",
    "pdp_socket_path",
)
_OPTIONAL_PATHS = ("git_path", "gitleaks_path", "gh_path", "docker_path")


class ProxyConfigError(HarnessError):
    """``proxy.json`` is missing, unreadable or does not validate."""


class ProxyConfig(HarnessModel):
    config_version: Literal[1]
    session_dir: str
    workspace_root: str
    user_home: str
    harness_home: str
    git_dir: str
    git_common_dir: str
    root_session: _Token
    profile: _Name
    manifest_digest: _Digest
    pdp_socket_path: str
    git_path: str | None = None
    git_place: GitPlace | None = None
    """The repository, as the launcher found it. Without it no git tool runs."""
    gitleaks_path: str | None = None
    gh_path: str | None = None
    docker_path: str | None = None
    protected_files: tuple[str, ...] = ()
    human_approval_paths: tuple[str, ...] = ()
    secret_paths: tuple[str, ...] = ()
    mcp_servers: tuple[McpServer, ...] = ()
    call_timeout_seconds: float = Field(
        default=DEFAULT_CALL_TIMEOUT_SECONDS, gt=0, le=MAX_CALL_TIMEOUT_SECONDS
    )

    @model_validator(mode="after")
    def _absolute_paths(self) -> Self:
        for name in _REQUIRED_PATHS:
            if not os.path.isabs(getattr(self, name)):
                raise ValueError(f"{name} must be an absolute path")
        for name in _OPTIONAL_PATHS:
            value: str | None = getattr(self, name)
            if value is not None and not os.path.isabs(value):
                raise ValueError(f"{name} must be an absolute path")
        return self


def config_path(session_dir: str) -> str:
    return os.path.join(session_dir, PROXY_CONFIG_NAME)


def read_proxy_config(session_dir: str) -> ProxyConfig:
    """Read and validate ``<session_dir>/proxy.json``; any failure raises ``ProxyConfigError``."""
    path = config_path(session_dir)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as error:
        raise ProxyConfigError(f"proxy configuration unreadable: {error.strerror}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ProxyConfigError("proxy configuration is not a regular file")
        if info.st_size > CONFIG_MAX_BYTES:
            raise ProxyConfigError("proxy configuration is too large")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(CONFIG_MAX_BYTES + 1)
    except OSError as error:
        raise ProxyConfigError(f"proxy configuration unreadable: {error.strerror}") from error
    finally:
        os.close(fd)
    if len(data) > CONFIG_MAX_BYTES:
        raise ProxyConfigError("proxy configuration is too large")
    try:
        config = ProxyConfig.model_validate(json.loads(data))
    except (ValueError, ValidationError) as error:
        raise ProxyConfigError("proxy configuration does not validate") from error
    if config.session_dir != os.path.realpath(session_dir):
        raise ProxyConfigError("proxy configuration belongs to another session directory")
    return config


def write_proxy_config(config: ProxyConfig) -> str:
    """Write ``proxy.json`` into the config's session directory (mode 0600); return its path."""
    path = config_path(config.session_dir)
    write_private_file(path, config.model_dump_json(indent=2).encode("utf-8") + b"\n")
    return path
