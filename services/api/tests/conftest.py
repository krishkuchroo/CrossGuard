"""Shared fixtures: a service configuration, one pull request and a seeded fake GitHub."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from crossguard_api.config import AllowlistConfig, RepositoryEntry, ServiceConfig
from crossguard_api.ports import PortsFactory
from crossguard_api.runner import AttemptRunner
from crossguard_api.state import MemoryStateStore, StateStore
from crossguard_api.testing import FakeClock, FakeServiceGitHub
from crossguard_audit import LedgerAuditSink, MemoryChainStore
from crossguard_pipeline import PullRequestRef

REPO = "example-org/acme-ledger"
HEAD = "a" * 40
BASE = "b" * 40

RunnerFactory = Callable[..., AttemptRunner]


def service_config(tmp_path: Path, **overrides: object) -> ServiceConfig:
    values: dict[str, object] = {
        "app_id": 1,
        "private_key_file": tmp_path / "key",
        "webhook_secret_file": tmp_path / "secret",
        "workdir": tmp_path / "work",
        "allowlist": AllowlistConfig(
            installation_ids=frozenset({9001}),
            repositories=(RepositoryEntry(id=5001, full_name=REPO),),
            user_ids=frozenset({111}),
        ),
    }
    values.update(overrides)
    return ServiceConfig.model_validate(values)


@pytest.fixture
def config(tmp_path: Path) -> ServiceConfig:
    return service_config(tmp_path)


@pytest.fixture
def pr() -> PullRequestRef:
    return PullRequestRef(
        repo=REPO,
        repo_id=5001,
        pr_number=12,
        head_sha=HEAD,
        base_sha=BASE,
        base_ref="main",
        head_repo_id=5001,
        author_id=111,
        installation_id=9001,
    )


@pytest.fixture
def github(pr: PullRequestRef) -> FakeServiceGitHub:
    fake = FakeServiceGitHub()
    fake.add_pull_request(pr)
    return fake


@pytest.fixture
def state() -> MemoryStateStore:
    return MemoryStateStore()


@pytest.fixture
def sink() -> LedgerAuditSink:
    return LedgerAuditSink(MemoryChainStore())


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def make_runner(
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    sink: LedgerAuditSink,
    clock: FakeClock,
) -> Iterator[RunnerFactory]:
    """Build runners over the shared doubles; every one is shut down when the test ends."""
    built: list[AttemptRunner] = []

    def factory(
        *,
        config: ServiceConfig = config,
        state: StateStore = state,
        ports: PortsFactory | None = None,
        github: FakeServiceGitHub = github,
    ) -> AttemptRunner:
        runner = AttemptRunner(config, github, state, sink, ports=ports, clock=clock)
        built.append(runner)
        return runner

    yield factory
    for runner in built:
        runner.shutdown(supersede_running=True)
