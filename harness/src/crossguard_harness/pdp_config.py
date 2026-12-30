"""The policy decision point's configuration: ``pdp.json`` in the session directory.

The launcher writes this file before the PDP starts. Mode, headless, the policy location
and the lists are fixed at launch: the PDP reads them once and never rewrites the file
(D-15). The file is read without following a symlink and is size-bounded.
"""

from __future__ import annotations

import json
import os
import stat
from typing import Annotated, Literal, Self

from pydantic import Field, ValidationError, model_validator

from crossguard_contracts import PolicyMode

from .base import HarnessError, HarnessModel
from .paths import write_private_file
from .policy_engine import ProfileFacts

PDP_CONFIG_NAME = "pdp.json"
CONFIG_MAX_BYTES = 1_048_576

_Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
_Token = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
_Name = Annotated[str, Field(min_length=1)]


class PdpConfigError(HarnessError):
    """``pdp.json`` is missing, unreadable or does not validate."""


class PdpConfig(HarnessModel):
    config_version: Literal[1]
    session_dir: str
    workspace_root: str
    root_session: _Token
    profile: _Name
    manifest_digest: _Digest
    mode: PolicyMode
    headless: bool
    policy_dir: str
    policy_bundle_version: _Name
    opa_path: str
    secret_paths: tuple[str, ...] = ()
    protected_files: tuple[str, ...] = ()
    profile_facts: ProfileFacts = Field(default_factory=ProfileFacts)
    resumed: bool = False
    """The arguments ask for an earlier conversation."""

    @model_validator(mode="after")
    def _absolute_paths(self) -> Self:
        for name in ("session_dir", "workspace_root", "policy_dir", "opa_path"):
            if not os.path.isabs(getattr(self, name)):
                raise ValueError(f"{name} must be an absolute path")
        return self


def config_path(session_dir: str) -> str:
    return os.path.join(session_dir, PDP_CONFIG_NAME)


def read_pdp_config(session_dir: str) -> PdpConfig:
    """Read and validate ``<session_dir>/pdp.json``; any failure raises ``PdpConfigError``."""
    path = config_path(session_dir)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as error:
        raise PdpConfigError(f"pdp configuration unreadable: {error.strerror}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise PdpConfigError("pdp configuration is not a regular file")
        if info.st_size > CONFIG_MAX_BYTES:
            raise PdpConfigError("pdp configuration is too large")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(CONFIG_MAX_BYTES + 1)
    except OSError as error:
        raise PdpConfigError(f"pdp configuration unreadable: {error.strerror}") from error
    finally:
        os.close(fd)
    if len(data) > CONFIG_MAX_BYTES:
        raise PdpConfigError("pdp configuration is too large")
    try:
        config = PdpConfig.model_validate(json.loads(data))
    except (ValueError, ValidationError) as error:
        raise PdpConfigError("pdp configuration does not validate") from error
    if config.session_dir != os.path.realpath(session_dir):
        raise PdpConfigError("pdp configuration belongs to another session directory")
    return config


def write_pdp_config(config: PdpConfig) -> str:
    """Write ``pdp.json`` into the config's session directory (mode 0600); return its path."""
    path = config_path(config.session_dir)
    write_private_file(path, config.model_dump_json(indent=2).encode("utf-8") + b"\n")
    return path
