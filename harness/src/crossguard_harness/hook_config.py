"""The hook client's configuration: ``hook.json`` in the session directory.

The launcher writes this file before the session starts. The hook reads everything it
needs that is not on its standard input from here, never from the workspace and never
from the environment (the one exception is the root-session token). The file is read
without following a symlink and is size-bounded.
"""

from __future__ import annotations

import json
import os
import stat
from typing import Annotated, Literal, Self

from pydantic import Field, ValidationError, model_validator

from .base import HarnessError, HarnessModel
from .own_git import GitPlace
from .paths import write_private_file

HOOK_CONFIG_NAME = "hook.json"
CONFIG_MAX_BYTES = 1_048_576

_Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
_Name = Annotated[str, Field(min_length=1)]


class HookConfigError(HarnessError):
    """``hook.json`` is missing, unreadable or does not validate."""


class HookConfig(HarnessModel):
    config_version: Literal[1]
    session_dir: str
    workspace_root: str
    profile: _Name
    manifest_digest: _Digest
    socket_path: str
    headless: bool
    secret_paths: tuple[str, ...] = ()
    protected_files: tuple[str, ...] = ()
    egress_allowlist: tuple[str, ...] = ()
    git_path: str | None = None
    git_is_closed: bool = False
    """The settings of this session keep commands from writing the git directories."""
    git_place: GitPlace | None = None
    """The repository, as the launcher found it. Without it the hook runs no git."""

    @model_validator(mode="after")
    def _absolute_paths(self) -> Self:
        for name in ("session_dir", "workspace_root", "socket_path"):
            if not os.path.isabs(getattr(self, name)):
                raise ValueError(f"{name} must be an absolute path")
        if self.git_path is not None and not os.path.isabs(self.git_path):
            raise ValueError("git_path must be an absolute path")
        return self


def config_path(session_dir: str) -> str:
    return os.path.join(session_dir, HOOK_CONFIG_NAME)


def read_hook_config(session_dir: str) -> HookConfig:
    """Read and validate ``<session_dir>/hook.json``; any failure raises ``HookConfigError``."""
    path = config_path(session_dir)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as error:
        raise HookConfigError(f"hook configuration unreadable: {error.strerror}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise HookConfigError("hook configuration is not a regular file")
        if info.st_size > CONFIG_MAX_BYTES:
            raise HookConfigError("hook configuration is too large")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(CONFIG_MAX_BYTES + 1)
    except OSError as error:
        raise HookConfigError(f"hook configuration unreadable: {error.strerror}") from error
    finally:
        os.close(fd)
    if len(data) > CONFIG_MAX_BYTES:
        raise HookConfigError("hook configuration is too large")
    try:
        config = HookConfig.model_validate(json.loads(data))
    except (ValueError, ValidationError) as error:
        raise HookConfigError("hook configuration does not validate") from error
    if config.session_dir != os.path.realpath(session_dir):
        raise HookConfigError("hook configuration belongs to another session directory")
    return config


def write_hook_config(config: HookConfig) -> str:
    """Write ``hook.json`` into the config's session directory (mode 0600); return its path."""
    path = config_path(config.session_dir)
    write_private_file(path, config.model_dump_json(indent=2).encode("utf-8") + b"\n")
    return path
