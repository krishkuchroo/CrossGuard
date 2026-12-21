"""Launcher configuration: resource limits and the one TOML file that sets them.

``CROSSGUARD_SANDBOX_CONFIG`` names the file; the default is
``~/.config/crossguard/sandbox.toml``. The bearer token is read from the file ``token_file``
names; no secret value appears in the configuration file, in an environment variable, in argv,
in a log line or in an exception message: errors name the field and the fix only.

``RunLimits`` is defined here, not in ``runtime.py``, so that only ``launcher.py`` and ``cli.py``
import the module that talks to Docker. Nothing in this file touches Docker.
"""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Final, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from .dockerfile import BASE_IMAGE, DEFAULT_BASE_IMAGE

CONFIG_ENV: Final = "CROSSGUARD_SANDBOX_CONFIG"
DEFAULT_CONFIG_PATH: Final = Path("~/.config/crossguard/sandbox.toml")
MIN_TOKEN_BYTES: Final = 32

# The one internal-only network a run may join. The rule matches a plain Docker network name:
# no colon (``container:<id>``), no leading dash, no whitespace.
NETWORK_NAME: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
RESERVED_NETWORKS: Final = frozenset({"none", "host", "bridge", "default"})

# How many commands the in-container runner may run one after another (proof before, patch,
# proof after, the test command). The per-command limit times this must stay below the whole
# run's limit, so the runner reports its own timeout before the launcher kills the container.
RUNNER_PHASES: Final = 4


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RunLimits(_Model):
    """Fixed resource limits for one run; a request may only lower ``timeout_seconds``."""

    memory_mb: int = Field(default=1024, gt=0)
    cpus: float = Field(default=1.0, gt=0)
    pids: int = Field(default=256, gt=0)
    # Wall clock for one run, and for one build. Larger than RUNNER_PHASES * phase_timeout_seconds
    # (D-03 recorded 600; the per-command budget of 150 seconds needs more than that).
    timeout_seconds: int = Field(default=720, gt=0)
    work_mb: int = Field(default=512, gt=0)
    max_output_bytes: int = Field(default=1_048_576, gt=0)
    # The runner's per-command limit. The launcher puts it in the job; a request never sets it.
    phase_timeout_seconds: int = Field(default=150, gt=0)

    @model_validator(mode="after")
    def _phases_fit(self) -> Self:
        if RUNNER_PHASES * self.phase_timeout_seconds >= self.timeout_seconds:
            raise ValueError(
                f"{RUNNER_PHASES} * phase_timeout_seconds must be below timeout_seconds"
            )
        return self


class ConfigError(Exception):
    """The configuration or the token file is unusable. The message names the fix."""


class LauncherConfig(_Model):
    token_file: Path
    listen_host: str = "127.0.0.1"
    listen_port: int = Field(default=8090, ge=1, le=65535)
    internal_network: str | None = None
    base_image: str = DEFAULT_BASE_IMAGE
    limits: RunLimits = RunLimits()
    max_context_bytes: int = Field(default=209_715_200, gt=0)
    max_concurrent_runs: int = Field(default=1, ge=1)
    docker_path: str = Field(default="docker", min_length=1)

    @field_validator("internal_network")
    @classmethod
    def _network(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if NETWORK_NAME.fullmatch(value) is None or value in RESERVED_NETWORKS:
            raise ValueError("must be a plain network name, not none, host, bridge or default")
        return value

    @field_validator("base_image")
    @classmethod
    def _base(cls, value: str) -> str:
        if BASE_IMAGE.fullmatch(value) is None:
            raise ValueError("must be a lower-case image reference such as python:3.12-slim")
        return value

    @field_validator("docker_path")
    @classmethod
    def _docker(cls, value: str) -> str:
        if value.startswith("-") or "\x00" in value:
            raise ValueError("must be a path or a command name")
        return value


def _describe(error: ValidationError) -> str:
    # pydantic's own text can echo the offending input, so only the location and the error
    # type are used; messages come from this module's validators (they carry no input).
    parts: list[str] = []
    for item in error.errors(include_input=False, include_url=False):
        where = ".".join(str(part) for part in item["loc"]) or "<root>"
        detail = item["type"]
        if detail == "value_error":
            detail = item["msg"].removeprefix("Value error, ")
        parts.append(f"{where} ({detail})")
    return ", ".join(parts)


def config_path(path: Path | None = None, environ: Mapping[str, str] = os.environ) -> Path:
    """The configuration file to read: ``path``, else ``CROSSGUARD_SANDBOX_CONFIG``, else the
    default."""
    if path is not None:
        return path
    named = environ.get(CONFIG_ENV)
    return Path(named) if named else DEFAULT_CONFIG_PATH.expanduser()


def load_config(
    path: Path | None = None, environ: Mapping[str, str] = os.environ
) -> LauncherConfig:
    path = config_path(path, environ)
    try:
        raw = path.read_bytes()
    except OSError:
        raise ConfigError(
            f"cannot read the configuration file {path}: create it (see sandbox.example.toml) "
            f"or set {CONFIG_ENV}"
        ) from None
    try:
        document = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise ConfigError(f"the configuration file {path} is not valid TOML") from None
    try:
        return LauncherConfig.model_validate(document)
    except ValidationError as exc:
        raise ConfigError(f"invalid configuration in {path}: {_describe(exc)}") from None


def load_token(config: LauncherConfig) -> bytes:
    """Read the bearer token from ``token_file``: at least 32 bytes once stripped."""
    path = config.token_file
    try:
        value = path.read_bytes().strip()
    except OSError:
        raise ConfigError(
            f"token_file names a file that cannot be read: {path}; create it or fix the path"
        ) from None
    if not value:
        raise ConfigError(f"token_file names an empty file: {path}; put the bearer token in it")
    if len(value) < MIN_TOKEN_BYTES:
        raise ConfigError(
            f"token_file {path} holds a token shorter than {MIN_TOKEN_BYTES} bytes; "
            "generate a longer one"
        )
    return value
