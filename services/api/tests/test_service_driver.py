"""The ``driver`` switch: ``inprocess`` is the default and loads no Temporal module.

No Temporal server is started or contacted: the ``temporal`` driver is built with a fake
workflow client (``crossguard_worker.testing.FakeWorkflowClient``), so nothing here shows the
driver working against a real server.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from crossguard_api.config import ConfigError, ServiceConfig, ServiceSecrets, load_config
from crossguard_api.db import SqliteDatabase
from crossguard_api.reconciler import reconcile_once
from crossguard_api.runner import AttemptRunner
from crossguard_api.service import build_service
from crossguard_api.testing import FakeServiceGitHub
from crossguard_pipeline import CHECK_RUN_NAME, PullRequestRef
from crossguard_worker.submitter import TemporalSubmitter
from crossguard_worker.testing import FakeWorkflowClient

from .conftest import REPO, service_config


def _temporal_config(tmp_path: Path, **overrides: object) -> ServiceConfig:
    values: dict[str, object] = {
        "driver": "temporal",
        "state_db": tmp_path / "state.db",
        "audit_db": tmp_path / "audit.db",
    }
    values.update(overrides)
    return service_config(tmp_path, **values)


def test_the_default_driver_is_in_process(tmp_path: Path) -> None:
    config = service_config(tmp_path)
    assert config.driver == "inprocess"
    service = build_service(config, _secrets(), github=FakeServiceGitHub())
    try:
        assert isinstance(service.runner, AttemptRunner)
    finally:
        service.runner.shutdown(supersede_running=False)


def _secrets() -> ServiceSecrets:
    return ServiceSecrets(webhook_secret=b"placeholder", private_key_pem=b"placeholder")


@pytest.mark.parametrize(
    ("missing", "field"),
    [("state_db", "state_db"), ("audit_db", "audit_db")],
)
def test_temporal_without_a_durable_store_is_refused_naming_the_field(
    tmp_path: Path, missing: str, field: str
) -> None:
    values: dict[str, object] = {"driver": "temporal"}
    if missing == "audit_db":
        values["state_db"] = tmp_path / "state.db"
    config = service_config(tmp_path, **values)
    with pytest.raises(ConfigError, match=field):
        build_service(
            config, _secrets(), github=FakeServiceGitHub(), temporal_client=FakeWorkflowClient()
        )


def test_a_configuration_file_with_temporal_and_no_durable_store_is_refused(
    tmp_path: Path,
) -> None:
    path = tmp_path / "service.toml"
    path.write_text(
        "\n".join(
            [
                "app_id = 1",
                f'private_key_file = "{tmp_path / "key"}"',
                f'webhook_secret_file = "{tmp_path / "secret"}"',
                f'workdir = "{tmp_path / "work"}"',
                'driver = "temporal"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="state_db"):
        load_config(path)
    path.write_text(path.read_text(encoding="utf-8") + f'state_db = "{tmp_path / "s.db"}"\n')
    with pytest.raises(ConfigError, match="audit_db"):
        load_config(path)


def test_the_temporal_driver_submits_through_the_client_and_stores_the_trigger(
    tmp_path: Path,
) -> None:
    config = _temporal_config(tmp_path)
    client = FakeWorkflowClient()
    github = FakeServiceGitHub()
    service = build_service(config, _secrets(), github=github, temporal_client=client)
    try:
        assert isinstance(service.runner, TemporalSubmitter)
        pr = _pr()
        github.add_pull_request(pr, open_=False)
        run_id = service.runner.submit(pr)
        (started,) = client.started.values()
        assert started.review.run_id == run_id
        with SqliteDatabase(tmp_path / "state.db").transaction() as tx:
            row = tx.fetchone(
                "SELECT kind FROM run_blobs WHERE digest = ?", (started.review.trigger_ref,)
            )
        assert row == ("pr",)
    finally:
        service.runner.shutdown(supersede_running=True)


def test_the_reconciler_aborts_a_check_run_whose_workflow_is_gone_and_starts_a_new_attempt(
    tmp_path: Path,
) -> None:
    config = _temporal_config(tmp_path)
    client = FakeWorkflowClient()
    github = FakeServiceGitHub()
    pr = _pr()
    github.add_pull_request(pr)
    stale = github.seed_check_run(REPO, pr.head_sha, CHECK_RUN_NAME, "in_progress")
    service = build_service(config, _secrets(), github=github, temporal_client=client)
    try:
        # an attempt row left by a process whose workflow no longer runs
        service.state.begin_attempt(
            pr.run_id, pr.repo, pr.pr_number, pr.head_sha, pr.attempt, pr.entry
        )
        report = reconcile_once(config, github, service.state, service.runner)
        assert report.aborted == (stale,)
        assert github.get(stale).conclusion == "cancelled"
        assert len(report.started) == 1
        assert report.started[0] != pr.run_id
        assert [row.run_id for row in service.state.in_flight(pr.repo, pr.pr_number)] == [
            report.started[0]
        ]
        assert list(client.started) == [report.started[0]]
    finally:
        service.runner.shutdown(supersede_running=True)


def _pr() -> PullRequestRef:
    return PullRequestRef(
        repo=REPO,
        repo_id=5001,
        pr_number=12,
        head_sha="a" * 40,
        base_sha="b" * 40,
        base_ref="main",
        head_repo_id=5001,
        author_id=111,
        installation_id=9001,
    )


# ---------------------------------------------------------------- no Temporal import by default


def _modules_after(*imports: str) -> set[str]:
    code = "import sys\n" + "".join(f"import {name}\n" for name in imports)
    code += "print(','.join(sorted(m for m in sys.modules if m.split('.')[0] == 'temporalio')))\n"
    done = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True, timeout=120
    )
    return {name for name in done.stdout.strip().split(",") if name}


def test_importing_the_api_loads_no_temporal_module() -> None:
    assert (
        _modules_after("crossguard_api.service", "crossguard_api.app", "crossguard_api.cli")
        == set()
    )


def test_importing_the_worker_submitter_does_load_temporal() -> None:
    # positive control for the check above
    assert "temporalio" in _modules_after("crossguard_worker.submitter")
