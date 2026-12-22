"""``WorkerConfig``: what ``crossguard worker`` reads, and the deps it builds from it.

One TOML file; ``CROSSGUARD_WORKER_CONFIG`` names it (default
``~/.config/crossguard/worker.toml``). Secrets (database connection strings, the sandbox
launcher's bearer token) are read from the files the configuration names; no secret value is in
the file, in argv, in a log line, in a message or in an exception text.

A worker serves the ``scan``, ``llm`` and ``sandbox`` queues. The ``github`` queue holds the
GitHub App key and is served only by ``crossguard serve`` (``driver = "temporal"``); this
configuration has no App key field and refuses the queue by name.

``checkouts_root`` must be the directory the preparing process writes the review trees to: for
a ``crossguard serve`` with ``driver = "temporal"`` that is its ``workdir``. Workers on other
hosts or containers need that directory as a shared volume. A message never carries a path to
work around this; a worker that finds no tree under its own ``checkouts_root`` fails the stage.

Never executed against a Temporal server.
"""

from __future__ import annotations

import os
import tomllib
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from crossguard_api.config import ConfigError, check_otlp_endpoint
from crossguard_api.db import Database, PostgresDatabase, SqliteDatabase
from crossguard_api.ports import PortsFactory
from crossguard_api.state import SqlStateStore
from crossguard_audit import ChainStore, LedgerAuditSink, PostgresChainStore, SqliteChainStore
from crossguard_ops.telemetry import Telemetry, build_telemetry
from crossguard_pipeline import PatchSandboxPort
from crossguard_sandbox.client import LauncherSandbox

from .activities import WorkerDeps, deps_for_queue
from .refs import SqlContentStore

CONFIG_ENV: Final = "CROSSGUARD_WORKER_CONFIG"
DEFAULT_CONFIG_PATH: Final = Path("~/.config/crossguard/worker.toml")
WORKER_QUEUES: Final = ("scan", "llm", "sandbox")

SandboxFactory = Callable[[str, str], PatchSandboxPort]
"""``(launcher url, bearer token) -> port``; a fake in tests."""


class WorkerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    temporal_address: str = "127.0.0.1:7233"
    namespace: str = "default"
    queues: tuple[str, ...] = WORKER_QUEUES
    checkouts_root: Path
    state_db: Path | None = None
    state_dsn_file: Path | None = None
    audit_db: Path | None = None
    audit_dsn_file: Path | None = None
    sandbox_launcher_url: str | None = None
    sandbox_token_file: Path | None = None
    max_concurrent_activities: int = Field(default=2, ge=1)
    otlp_endpoint: str | None = None
    """The telemetry collector, OTLP over HTTP; without it nothing is exported."""


def refuse_github_queue(queues: tuple[str, ...]) -> None:
    if "github" in queues:
        raise ConfigError(
            "the github queue holds the GitHub App key and is served by crossguard serve "
            '(driver = "temporal"), not by crossguard worker'
        )


def check_worker_config(config: WorkerConfig) -> None:
    """Cross-field rules; ``ConfigError`` names the field."""
    if (config.state_db is None) == (config.state_dsn_file is None):
        raise ConfigError("set exactly one of state_db and state_dsn_file")
    if (config.audit_db is None) == (config.audit_dsn_file is None):
        raise ConfigError("set exactly one of audit_db and audit_dsn_file")
    check_otlp_endpoint(config.otlp_endpoint)
    refuse_github_queue(config.queues)
    if not config.queues:
        raise ConfigError("queues is empty: name at least one of scan, llm, sandbox")
    if len(set(config.queues)) != len(config.queues):
        raise ConfigError("queues names a queue more than once")
    for queue in config.queues:
        if queue not in WORKER_QUEUES:
            raise ConfigError("queues names an unknown queue: use scan, llm or sandbox")
    if "sandbox" in config.queues:
        if config.sandbox_launcher_url is None:
            raise ConfigError("the sandbox queue needs sandbox_launcher_url")
        if config.sandbox_token_file is None:
            raise ConfigError("the sandbox queue needs sandbox_token_file")


def with_queues(config: WorkerConfig, queues: tuple[str, ...]) -> WorkerConfig:
    """``config`` serving ``queues`` instead, checked again."""
    changed = config.model_copy(update={"queues": queues})
    check_worker_config(changed)
    return changed


def worker_config_path(path: Path | None = None, environ: Mapping[str, str] = os.environ) -> Path:
    if path is not None:
        return path
    named = environ.get(CONFIG_ENV)
    return Path(named) if named else DEFAULT_CONFIG_PATH.expanduser()


def _describe(error: ValidationError) -> str:
    # pydantic's own text can echo the offending input, so only location and error type are used
    return ", ".join(
        f"{'.'.join(str(part) for part in item['loc']) or '<root>'} ({item['type']})"
        for item in error.errors(include_input=False, include_url=False)
    )


def load_worker_config(
    path: Path | None = None, environ: Mapping[str, str] = os.environ
) -> WorkerConfig:
    """Read and check the configuration; ``ConfigError`` otherwise."""
    path = worker_config_path(path, environ)
    try:
        raw = path.read_bytes()
    except OSError:
        raise ConfigError(
            f"cannot read the configuration file {path}: create it or set {CONFIG_ENV}"
        ) from None
    try:
        document = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise ConfigError(f"the configuration file {path} is not valid TOML") from None
    try:
        config = WorkerConfig.model_validate(document)
    except ValidationError as exc:
        raise ConfigError(f"invalid configuration in {path}: {_describe(exc)}") from None
    check_worker_config(config)
    return config


def _read_secret(path: Path, field_name: str) -> str:
    try:
        value = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        raise ConfigError(
            f"{field_name} names a file that cannot be read: {path}; create it or fix the path"
        ) from None
    if not value:
        raise ConfigError(f"{field_name} names an empty file: {path}; put the secret in it")
    return value


def check_secret_files(config: WorkerConfig) -> None:
    """Read each secret file the configuration names, to refuse a missing or empty one early."""
    if config.state_dsn_file is not None:
        _read_secret(config.state_dsn_file, "state_dsn_file")
    if config.audit_dsn_file is not None:
        _read_secret(config.audit_dsn_file, "audit_dsn_file")
    if "sandbox" in config.queues and config.sandbox_token_file is not None:
        _read_secret(config.sandbox_token_file, "sandbox_token_file")


def state_database(config: WorkerConfig) -> Database:
    if config.state_db is not None:
        return SqliteDatabase(config.state_db)
    if config.state_dsn_file is not None:
        return PostgresDatabase(_read_secret(config.state_dsn_file, "state_dsn_file"))
    raise ConfigError("set exactly one of state_db and state_dsn_file")


def audit_chains(config: WorkerConfig) -> ChainStore:
    if config.audit_db is not None:
        return SqliteChainStore(config.audit_db)
    if config.audit_dsn_file is not None:
        return PostgresChainStore(_read_secret(config.audit_dsn_file, "audit_dsn_file"))
    raise ConfigError("set exactly one of audit_db and audit_dsn_file")


def build_queue_deps(
    config: WorkerConfig,
    queue: Literal["scan", "llm", "sandbox"] | str,
    *,
    ports: PortsFactory | None = None,
    sandbox: SandboxFactory | None = None,
    telemetry: Telemetry | None = None,
) -> WorkerDeps:
    """The deps of a worker on ``queue``: only the ports that queue needs.

    Every queue gets the content store, the audit ledger and a read-only attempt lookup backed
    by the shared state database, so a stage can tell that its attempt is no longer in flight.
    ``scan`` holds no model provider, no sandbox and no GitHub client; ``llm`` holds the model
    provider from ``ports`` and nothing else; ``sandbox`` holds the launcher client and nothing
    else. ``github`` is not a worker queue. The launcher client sends the span that is open when
    it runs, so the runner in the sandbox gets that span's ``traceparent``.
    """
    if queue not in WORKER_QUEUES:
        raise ConfigError("queues names an unknown queue: use scan, llm or sandbox")
    if telemetry is None:
        telemetry = build_telemetry("crossguard-worker", None)
    db = state_database(config)
    store = SqlContentStore(db)
    store.ensure_schema()
    attempts = SqlStateStore(db)
    attempts.ensure_schema()
    audit = LedgerAuditSink(audit_chains(config))
    root = config.checkouts_root
    if queue == "llm":
        factory = PortsFactory() if ports is None else ports
        return deps_for_queue(
            "llm",
            store=store,
            audit=audit,
            checkouts_root=root,
            llm=factory.llm(),
            attempts=attempts,
            telemetry=telemetry,
        )
    if queue == "sandbox":
        if config.sandbox_launcher_url is None or config.sandbox_token_file is None:
            raise ConfigError("the sandbox queue needs sandbox_launcher_url and sandbox_token_file")
        token = _read_secret(config.sandbox_token_file, "sandbox_token_file")
        return deps_for_queue(
            "sandbox",
            store=store,
            audit=audit,
            checkouts_root=root,
            sandbox=(
                LauncherSandbox(
                    config.sandbox_launcher_url, token, traceparent=telemetry.traceparent
                )
                if sandbox is None
                else sandbox(config.sandbox_launcher_url, token)
            ),
            attempts=attempts,
            telemetry=telemetry,
        )
    return deps_for_queue(
        "scan",
        store=store,
        audit=audit,
        checkouts_root=root,
        attempts=attempts,
        telemetry=telemetry,
    )
