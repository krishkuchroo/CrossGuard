"""The checks of a developer's machine: Docker, the secret files, disk, memory, the local model."""

from __future__ import annotations

import shlex
from collections.abc import Mapping
from pathlib import Path
from typing import Final

from .core import Check, as_warning
from .machine import HOST_DISK_FAIL, HOST_DISK_WARN, disk_check, memory_check
from .parts import command_version, docker_command, docker_daemon, local_model, secret_file
from .probes import SYSTEM, Probes

SECRETS_DIR_ENV: Final = "CROSSGUARD_SECRETS_DIR"
MIN_COMPOSE: Final = (2, 24, 0)
"""Chosen, not measured: no older version has been tried."""

_RANDOM: Final = ("github-webhook-secret", "sandbox-launcher-token", "postgres-password")
# file name -> what a person has to do to get its content
_BY_HAND: Final[Mapping[str, str]] = {
    "github-app.pem": "download a private key on the GitHub App's settings page and move it to",
    "claude-code-oauth-token": "run `claude setup-token` and write the token it prints to",
    "postgres-dsn": "write postgresql://crossguard:<password>@postgres:5432/crossguard, with the "
    "content of postgres-password as <password>, to",
    "grafana-otlp-auth": "only for Grafana Cloud: write the base64 of <instance>:<token> to",
    "smee-url": "make a channel at https://smee.io and write its address to",
}
_OPTIONAL: Final = ("grafana-otlp-auth",)
SECRET_FILES: Final = (
    "github-app.pem",
    "github-webhook-secret",
    "sandbox-launcher-token",
    "postgres-password",
    "claude-code-oauth-token",
    "postgres-dsn",
    "grafana-otlp-auth",
    "smee-url",
)


def secrets_dir(environ: Mapping[str, str], home: Path) -> Path:
    named = environ.get(SECRETS_DIR_ENV)
    return Path(named).expanduser() if named else home / ".config" / "crossguard"


def _how_to_make(name: str, path: Path) -> str:
    quoted = shlex.quote(str(path))
    if name in _RANDOM:
        folder = shlex.quote(str(path.parent))
        return f"umask 077 && mkdir -p {folder} && openssl rand -hex 32 > {quoted}"
    return f"{_BY_HAND[name]} {path}, then chmod 600 {quoted}"


def _secret(name: str, path: Path) -> Check:
    check = secret_file(name, path, make=_how_to_make(name, path), owner_only=True)
    # the offline variant of the compose file needs no Grafana Cloud
    return as_warning(check) if name in _OPTIONAL else check


def host_checks(
    secrets_dir: Path,
    *,
    ollama_url: str | None = None,
    ollama_model: str | None = None,
    probes: Probes = SYSTEM,
) -> tuple[Check, ...]:
    return (
        docker_command(probes),
        docker_daemon(probes),
        command_version(
            "docker compose",
            ("docker", "compose", "version", "--short"),
            minimum=MIN_COMPOSE,
            fix="install or update the Compose plugin (it comes with Docker Desktop)",
            probes=probes,
        ),
        *(_secret(name, secrets_dir / name) for name in SECRET_FILES),
        disk_check(
            "disk",
            Path.home(),
            fail_below=HOST_DISK_FAIL,
            warn_below=HOST_DISK_WARN,
            probes=probes,
        ),
        memory_check("memory", probes=probes),
        local_model(ollama_url, ollama_model, probes),
    )
