"""Wire the service together: state, audit, GitHub client, runner, reconciler and anchoring.

``build_service`` turns a configuration and its secrets into a ``Service``;
``create_service_app`` puts the receiver in front of it; ``service_lifespan`` runs the
reconciler (at startup and every ``reconcile_interval_seconds``) and, when ``anchors_dir`` is
set, anchors the ledger head every ``anchor_interval_seconds``. Anchoring only commits to a
local repository: nothing here pushes, and no remote or credential is configured.

Stated residual: until the Temporal driver lands, this process holds the GitHub App key and
runs the pipeline.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncGenerator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI

from crossguard_audit import (
    ChainStore,
    GitAnchorRepo,
    LedgerAuditSink,
    MemoryChainStore,
    PostgresChainStore,
    SqliteChainStore,
    ledger_head_from_stored,
)

from .app import AppDeps, create_app
from .config import ConfigError, ServiceConfig, ServiceSecrets
from .db import PostgresDatabase, SqliteDatabase
from .github_auth import AppAuth
from .github_client import GitHubAppClient, build_http_client
from .github_port import ServiceGitHub
from .ports import PortsFactory
from .reconciler import reconcile_once
from .runner import AttemptRunner
from .state import MemoryStateStore, SqlStateStore, StateStore

_LOG = logging.getLogger("crossguard_api.service")


@dataclass(frozen=True)
class Service:
    config: ServiceConfig
    github: ServiceGitHub
    state: StateStore
    sink: LedgerAuditSink
    chains: ChainStore
    runner: AttemptRunner


def _read_dsn(path: Path, field_name: str) -> str:
    try:
        dsn = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        raise ConfigError(
            f"{field_name} names a file that cannot be read: {path}; create it or fix the path"
        ) from None
    if not dsn:
        raise ConfigError(
            f"{field_name} names an empty file: {path}; put the connection string in it"
        )
    return dsn


def _make_state(config: ServiceConfig) -> StateStore:
    if config.state_db is not None:
        config.state_db.parent.mkdir(parents=True, exist_ok=True)
        sqlite_state = SqlStateStore(SqliteDatabase(config.state_db))
        sqlite_state.ensure_schema()
        return sqlite_state
    if config.state_dsn_file is not None:
        dsn = _read_dsn(config.state_dsn_file, "state_dsn_file")
        postgres_state = SqlStateStore(PostgresDatabase(dsn))
        postgres_state.ensure_schema()
        return postgres_state
    return MemoryStateStore()


def _make_chains(config: ServiceConfig) -> ChainStore:
    if config.audit_db is not None:
        config.audit_db.parent.mkdir(parents=True, exist_ok=True)
        return SqliteChainStore(config.audit_db)
    if config.audit_dsn_file is not None:
        return PostgresChainStore(_read_dsn(config.audit_dsn_file, "audit_dsn_file"))
    return MemoryChainStore()


def build_service(
    config: ServiceConfig,
    secrets: ServiceSecrets,
    *,
    github: ServiceGitHub | None = None,
    ports: PortsFactory | None = None,
) -> Service:
    """Build every part from the configuration; ``github`` and ``ports`` are test seams."""
    state = _make_state(config)
    chains = _make_chains(config)
    sink = LedgerAuditSink(chains)
    if github is None:
        http = build_http_client(config.github_api_url)
        github = GitHubAppClient(
            AppAuth(config.app_id, secrets.private_key_pem, http), http, app_id=config.app_id
        )
    # the work directory holds untrusted trees and scanner output that may contain credential
    # literals: owner-only, whatever the umask
    config.workdir.mkdir(parents=True, exist_ok=True)
    config.workdir.chmod(0o700)
    runner = AttemptRunner(config, github, state, sink, ports=ports)
    return Service(config, github, state, sink, chains, runner)


def anchor_once(service: Service) -> bool:
    """Commit the ledger head to the local anchors repository; ``True`` if a new anchor was made.

    ``False`` when anchoring is not configured, the ledger is empty or the head is already
    anchored. Nothing is pushed.
    """
    anchors_dir = service.config.anchors_dir
    if anchors_dir is None:
        return False
    head = ledger_head_from_stored(service.sink.ledger_stored())
    if head is None:
        return False
    repo = GitAnchorRepo(anchors_dir)
    repo.init()
    return repo.anchor(head) is not None


async def _loop(name: str, interval: float, job: Callable[[], object]) -> None:
    while True:
        try:
            await asyncio.to_thread(job)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            _LOG.error("%s failed error=%s", name, type(exc).__name__)
        await asyncio.sleep(interval)


def service_lifespan(service: Service) -> Callable[[FastAPI], AbstractAsyncContextManager[None]]:
    """The app lifespan: background loops while serving, live attempts superseded on exit."""
    config = service.config

    def reconcile() -> object:
        return reconcile_once(config, service.github, service.state, service.runner)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
        del app
        tasks = [
            asyncio.create_task(_loop("reconcile", config.reconcile_interval_seconds, reconcile))
        ]
        if config.anchors_dir is not None:
            tasks.append(
                asyncio.create_task(
                    _loop("anchor", config.anchor_interval_seconds, lambda: anchor_once(service))
                )
            )
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await asyncio.to_thread(service.runner.shutdown, supersede_running=True)

    return lifespan


def create_service_app(service: Service, secrets: ServiceSecrets) -> FastAPI:
    """The receiver in front of the runner, with the service lifespan."""
    config = service.config
    return create_app(
        AppDeps(
            webhook_secret=secrets.webhook_secret,
            max_payload_bytes=config.max_payload_bytes,
            allowlist=config.to_service_allowlist(),
            state=service.state,
            submit=service.runner.submit,
            lifespan=service_lifespan(service),
        )
    )
