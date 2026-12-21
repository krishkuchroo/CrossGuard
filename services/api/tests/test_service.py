"""The service wired together: a signed delivery through the real app to a completed Check Run.

The lifespan is not run by ``SyncClient``, so these tests enter it themselves, inside one event
loop, and drive the app through ``httpx.ASGITransport``. Nothing binds a port and no network is
used. Assertions are about properties, never about what the stub stages print.
"""

from __future__ import annotations

import asyncio
import json
import secrets as stdlib_secrets
import stat
import threading
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from crossguard_api.config import (
    ConfigError,
    ServiceConfig,
    ServiceSecrets,
    load_config,
    load_secrets,
)
from crossguard_api.runner import AttemptRunner
from crossguard_api.service import Service, anchor_once, build_service, create_service_app
from crossguard_api.signature import sign
from crossguard_api.state import AttemptStatus
from crossguard_api.testing import FakeServiceGitHub
from crossguard_audit import GitAnchorRepo, LedgerAuditSink, SqliteChainStore
from crossguard_contracts import Conclusion, RunRecord
from crossguard_pipeline import PullRequestRef
from crossguard_testkit.fixtures import PULL_REQUEST_OPENED

CONCLUSIONS = {conclusion.value for conclusion in Conclusion}
WAIT = 10.0


def _write_setup(
    tmp_path: Path, *, durable: bool = True, anchors: bool = False, extra: str = ""
) -> tuple[ServiceConfig, ServiceSecrets]:
    """A TOML configuration, a secret file and a runtime-generated key, all under ``tmp_path``."""
    secret_file = tmp_path / "webhook_secret"
    secret_file.write_text(stdlib_secrets.token_hex(32), encoding="utf-8")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_file = tmp_path / "app_key.pem"
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    lines = [
        "app_id = 123456",
        f'private_key_file = "{key_file}"',
        f'webhook_secret_file = "{secret_file}"',
        f'workdir = "{tmp_path / "work"}"',
    ]
    if durable:
        lines += [f'state_db = "{tmp_path / "state.db"}"', f'audit_db = "{tmp_path / "audit.db"}"']
    if anchors:
        lines.append(f'anchors_dir = "{tmp_path / "anchors"}"')
    lines += [
        extra,
        "[allowlist]",
        "installation_ids = [9001]",
        "user_ids = [1001]",
        "[[allowlist.repositories]]",
        "id = 5001",
        'full_name = "example-org/acme-ledger"',
    ]
    path = tmp_path / "service.toml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    config = load_config(path)
    return config, load_secrets(config)


def _inprocess(service: Service) -> AttemptRunner:
    """The in-process runner of a service built with the default driver."""
    assert isinstance(service.runner, AttemptRunner)
    return service.runner


def _fixture_pr() -> PullRequestRef:
    return PullRequestRef.from_pull_request_event(json.loads(PULL_REQUEST_OPENED.read_bytes()))


def test_a_signed_delivery_runs_the_pipeline_in_process_to_a_verified_ledger(
    tmp_path: Path,
) -> None:
    config, secrets = _write_setup(tmp_path)
    body = PULL_REQUEST_OPENED.read_bytes()
    github = FakeServiceGitHub()
    # not listed as open, so the startup reconcile does not start a second attempt
    github.add_pull_request(_fixture_pr(), open_=False)
    service = build_service(config, secrets, github=github)
    app = create_service_app(service, secrets)

    async def drive() -> str:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
                response = await c.post(
                    "/webhooks/github",
                    content=body,
                    headers={
                        "X-Hub-Signature-256": sign(secrets.webhook_secret, body),
                        "X-GitHub-Delivery": "delivery-e2e-1",
                        "X-GitHub-Event": "pull_request",
                    },
                )
            assert response.status_code == 202
            run_id = response.json()["run_id"]
            status = await asyncio.to_thread(_inprocess(service).wait, run_id, WAIT)
            assert status is AttemptStatus.COMPLETED
            return run_id

    run_id = asyncio.run(drive())
    assert len(github.check_run_list) == 1
    check_run = github.check_run_list[0]
    assert check_run.status == "completed"
    assert check_run.conclusion in CONCLUSIONS
    assert github.in_progress == []
    # a fresh sink over the audit file: the chain and the ledger verify from what was stored
    reopened = LedgerAuditSink(SqliteChainStore(tmp_path / "audit.db"))
    assert reopened.chain_is_intact()
    assert reopened.ledger_head() is not None
    stored = service.state.run_record(run_id)
    assert stored is not None
    assert RunRecord.model_validate_json(stored).run_id == run_id
    assert service.state.in_flight("example-org/acme-ledger", _fixture_pr().pr_number) == ()


def test_the_startup_reconcile_starts_an_attempt_for_an_open_pull_request(
    tmp_path: Path,
) -> None:
    config, secrets = _write_setup(tmp_path, durable=False)
    started = threading.Event()

    def hook(method: str) -> None:
        if method == "create_check_run":
            started.set()

    github = FakeServiceGitHub(hook=hook)
    pr = _fixture_pr()
    github.add_pull_request(pr)
    service = build_service(config, secrets, github=github)
    app = create_service_app(service, secrets)

    async def drive() -> AttemptStatus:
        async with app.router.lifespan_context(app):
            assert await asyncio.to_thread(started.wait, WAIT)
            return await asyncio.to_thread(
                _inprocess(service).wait, f"pr:{pr.repo}:{pr.pr_number}:{pr.head_sha}:1", WAIT
            )

    assert asyncio.run(drive()) is AttemptStatus.COMPLETED
    assert github.in_progress == []


def test_anchor_once_commits_one_anchor_and_not_the_same_head_twice(tmp_path: Path) -> None:
    config, secrets = _write_setup(tmp_path, durable=False, anchors=True)
    github = FakeServiceGitHub()
    pr = _fixture_pr()
    github.add_pull_request(pr, open_=False)
    service = build_service(config, secrets, github=github)
    try:
        assert anchor_once(service) is False  # an empty ledger has no head
        assert _inprocess(service).wait(service.runner.submit(pr), WAIT) is AttemptStatus.COMPLETED
        assert anchor_once(service) is True
        assert anchor_once(service) is False
        assert len(GitAnchorRepo(tmp_path / "anchors").records()) == 1
    finally:
        service.runner.shutdown(supersede_running=True)


def test_anchor_once_does_nothing_without_an_anchors_dir(tmp_path: Path) -> None:
    config, secrets = _write_setup(tmp_path, durable=False)
    service = build_service(config, secrets, github=FakeServiceGitHub())
    assert anchor_once(service) is False
    service.runner.shutdown(supersede_running=False)


def test_the_workdir_is_owner_only(tmp_path: Path) -> None:
    config, secrets = _write_setup(tmp_path, durable=False)
    service = build_service(config, secrets, github=FakeServiceGitHub())
    assert stat.S_IMODE(config.workdir.stat().st_mode) == 0o700
    service.runner.shutdown(supersede_running=False)


@pytest.mark.parametrize("field", ["state_dsn_file", "audit_dsn_file"])
def test_an_empty_dsn_file_is_refused_naming_the_field(tmp_path: Path, field: str) -> None:
    dsn_file = tmp_path / "dsn"
    dsn_file.write_text("\n", encoding="utf-8")
    extra = f'{field} = "{dsn_file}"'
    if field == "audit_dsn_file":
        extra += f'\nstate_db = "{tmp_path / "state.db"}"'
    config, secrets = _write_setup(tmp_path, durable=False, extra=extra)
    with pytest.raises(ConfigError, match=field):
        build_service(config, secrets, github=FakeServiceGitHub())
