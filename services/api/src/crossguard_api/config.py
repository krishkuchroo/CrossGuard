"""Service configuration: one TOML file that names secret files by path, never by value.

``CROSSGUARD_CONFIG`` names the file; the default is ``~/.config/crossguard/service.toml``.
Secrets (the webhook secret, the GitHub App private key, database DSNs) are read from the
files the configuration names. No secret value appears in the configuration file, in an
environment variable, in argv, in a log line or in an exception message: errors name the field
and the fix only.
"""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from crossguard_pipeline import ServiceAllowlist

CONFIG_ENV: Final = "CROSSGUARD_CONFIG"
DEFAULT_CONFIG_PATH: Final = Path("~/.config/crossguard/service.toml")


class ConfigError(Exception):
    """The configuration or a secret file it names is unusable. The message names the fix."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RepositoryEntry(_Model):
    id: int
    full_name: str


class AllowlistConfig(_Model):
    installation_ids: frozenset[int] = frozenset()
    repositories: tuple[RepositoryEntry, ...] = ()
    user_ids: frozenset[int] = frozenset()


class ServiceConfig(_Model):
    app_id: int
    private_key_file: Path
    webhook_secret_file: Path
    workdir: Path
    allowlist: AllowlistConfig = AllowlistConfig()
    max_payload_bytes: int = 2_097_152
    reconcile_interval_seconds: int = 300
    run_timeout_seconds: int = 960
    max_concurrent_runs: int = 1
    state_db: Path | None = None
    state_dsn_file: Path | None = None
    audit_db: Path | None = None
    audit_dsn_file: Path | None = None
    anchors_dir: Path | None = None
    anchor_interval_seconds: int = 3600
    listen_host: str = "127.0.0.1"
    listen_port: int = 8080
    github_api_url: str = "https://api.github.com"
    driver: Literal["inprocess", "temporal"] = "inprocess"
    """``inprocess`` runs the review in this process; ``temporal`` submits it to Temporal."""
    temporal_address: str = "127.0.0.1:7233"
    temporal_namespace: str = "default"
    otlp_endpoint: str | None = None
    """The telemetry collector, OTLP over HTTP; without it nothing is exported."""

    def to_service_allowlist(self) -> ServiceAllowlist:
        return ServiceAllowlist(
            installation_ids=self.allowlist.installation_ids,
            repository_ids=frozenset(repo.id for repo in self.allowlist.repositories),
            user_ids=self.allowlist.user_ids,
        )


def _describe(error: ValidationError) -> str:
    # pydantic's own text can echo the offending input, so only the location and the error
    # type are used.
    parts = [
        f"{'.'.join(str(part) for part in item['loc']) or '<root>'} ({item['type']})"
        for item in error.errors(include_input=False, include_url=False)
    ]
    return ", ".join(parts)


def check_driver(config: ServiceConfig) -> None:
    """The ``temporal`` driver needs durable state and audit stores (workers share them)."""
    if config.driver != "temporal":
        return
    if config.state_db is None and config.state_dsn_file is None:
        raise ConfigError(
            'driver = "temporal" needs a durable state store: set state_db or state_dsn_file '
            "(the workers read attempts and content from it)"
        )
    if config.audit_db is None and config.audit_dsn_file is None:
        raise ConfigError(
            'driver = "temporal" needs a durable audit store: set audit_db or audit_dsn_file '
            "(the workers append to the same ledger)"
        )


OTLP_ENDPOINT_RULE: Final = (
    "otlp_endpoint must be an http or https URL without user info, query or fragment, "
    "for example http://127.0.0.1:4318"
)


def check_otlp_endpoint(address: str | None) -> None:
    if address is None:
        return
    from crossguard_ops.telemetry import endpoint_problem  # only then: it loads the SDK

    if endpoint_problem(address) is not None:
        raise ConfigError(OTLP_ENDPOINT_RULE)


def _check_combinations(config: ServiceConfig) -> None:
    check_otlp_endpoint(config.otlp_endpoint)
    if config.state_db is not None and config.state_dsn_file is not None:
        raise ConfigError("set only one of state_db and state_dsn_file")
    if config.audit_db is not None and config.audit_dsn_file is not None:
        raise ConfigError("set only one of audit_db and audit_dsn_file")
    durable_audit = config.audit_db is not None or config.audit_dsn_file is not None
    durable_state = config.state_db is not None or config.state_dsn_file is not None
    if durable_audit and not durable_state:
        raise ConfigError(
            "a durable audit store needs a durable state store: set state_db or state_dsn_file "
            "(attempt numbers would otherwise restart and collide with finished audit chains)"
        )
    check_driver(config)


def config_path(path: Path | None = None, environ: Mapping[str, str] = os.environ) -> Path:
    """The configuration file to read: ``path``, else ``CROSSGUARD_CONFIG``, else the default."""
    if path is not None:
        return path
    named = environ.get(CONFIG_ENV)
    return Path(named) if named else DEFAULT_CONFIG_PATH.expanduser()


def load_config(path: Path | None = None, environ: Mapping[str, str] = os.environ) -> ServiceConfig:
    """Read the configuration from ``path``, else ``CROSSGUARD_CONFIG``, else the default."""
    path = config_path(path, environ)
    try:
        raw = path.read_bytes()
    except OSError:
        raise ConfigError(
            f"cannot read the configuration file {path}: create it (see service.example.toml) "
            f"or set {CONFIG_ENV}"
        ) from None
    try:
        document = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise ConfigError(f"the configuration file {path} is not valid TOML") from None
    try:
        config = ServiceConfig.model_validate(document)
    except ValidationError as exc:
        raise ConfigError(f"invalid configuration in {path}: {_describe(exc)}") from None
    _check_combinations(config)
    return config


@dataclass(frozen=True)
class ServiceSecrets:
    webhook_secret: bytes = field(repr=False)
    private_key_pem: bytes = field(repr=False)


def _read_secret(path: Path, field_name: str) -> bytes:
    try:
        value = path.read_bytes().strip()
    except OSError:
        raise ConfigError(
            f"{field_name} names a file that cannot be read: {path}; create it or fix the path"
        ) from None
    if not value:
        raise ConfigError(f"{field_name} names an empty file: {path}; put the secret in it")
    return value


def load_secrets(config: ServiceConfig) -> ServiceSecrets:
    """Read the webhook secret and the App private key from the files the configuration names."""
    return ServiceSecrets(
        webhook_secret=_read_secret(config.webhook_secret_file, "webhook_secret_file"),
        private_key_pem=_read_secret(config.private_key_file, "private_key_file"),
    )
