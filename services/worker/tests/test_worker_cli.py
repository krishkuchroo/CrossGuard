"""``crossguard worker`` and ``WorkerConfig``, without a Temporal server.

``Worker`` and ``connect_client`` are replaced by recording fakes, so what is shown is how each
worker would be built (its queue, pool, concurrency limit and deps), not that a real worker or a
server accepts it. The deps are built the way the command builds them and then used to run a
review by hand across all four queues.
"""

from __future__ import annotations

import argparse
import secrets
from pathlib import Path
from typing import Any, ClassVar

import pytest

from crossguard_api.db import SqliteDatabase
from crossguard_api.ports import UnavailableSandbox
from crossguard_api.state import SqlStateStore
from crossguard_audit import LedgerAuditSink, SqliteChainStore
from crossguard_cli.main import main as crossguard_main
from crossguard_pipeline import PatchSandboxPort
from crossguard_worker import cli as worker_cli
from crossguard_worker import codec
from crossguard_worker.activities import PortNotAvailable, ReviewActivities, deps_for_queue
from crossguard_worker.config import (
    CONFIG_ENV,
    WorkerConfig,
    build_queue_deps,
    load_worker_config,
)
from crossguard_worker.messages import (
    ACTIVITY_QUEUES,
    QUEUE_NAMES,
    REVIEW_ORDER,
    STAGE_OUTPUT,
    STAGE_REFS,
    StageCall,
    StageResult,
)
from crossguard_worker.refs import SqlContentStore
from crossguard_worker.testing import SeededReview, seeded_review


def write_config(
    tmp_path: Path, *, queues: str = '["sandbox"]', extra: str = "", token: str | None = None
) -> tuple[Path, str]:
    token = secrets.token_hex(24) if token is None else token
    token_file = tmp_path / "launcher_token"
    token_file.write_text(token, encoding="utf-8")
    path = tmp_path / "worker.toml"
    path.write_text(
        "\n".join(
            [
                f"queues = {queues}",
                f'checkouts_root = "{tmp_path / "work"}"',
                f'state_db = "{tmp_path / "state.db"}"',
                f'audit_db = "{tmp_path / "audit.db"}"',
                'sandbox_launcher_url = "http://127.0.0.1:8090"',
                f'sandbox_token_file = "{token_file}"',
                extra,
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return path, token


# ---------------------------------------------------------------- --check-config and refusals


def test_check_config_prints_the_summary_and_never_the_token(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path, token = write_config(tmp_path)
    assert crossguard_main(["worker", "--config", str(path), "--check-config"]) == 0
    out = capsys.readouterr()
    assert "temporal address: 127.0.0.1:7233" in out.out
    assert "namespace: default" in out.out
    assert "queues: sandbox" in out.out
    assert f"state store: sqlite {tmp_path / 'state.db'}" in out.out
    assert f"audit store: sqlite {tmp_path / 'audit.db'}" in out.out
    assert str(tmp_path / "launcher_token") in out.out
    assert token not in out.out + out.err
    # positive control: the token is in its file, so its absence above means something
    assert token in (tmp_path / "launcher_token").read_text(encoding="utf-8")


def test_the_github_queue_is_refused_naming_crossguard_serve(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path, _ = write_config(tmp_path)
    assert crossguard_main(["worker", "--config", str(path), "--queues", "github"]) == 2
    assert "crossguard serve" in capsys.readouterr().err
    write_config(tmp_path, queues='["scan", "github"]')
    assert crossguard_main(["worker", "--config", str(path), "--check-config"]) == 2
    assert "crossguard serve" in capsys.readouterr().err


def test_a_missing_file_names_the_environment_variable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(CONFIG_ENV, str(tmp_path / "absent.toml"))
    assert crossguard_main(["worker", "--check-config"]) == 2
    assert CONFIG_ENV in capsys.readouterr().err


@pytest.mark.parametrize(
    ("old", "new", "field"),
    [
        ("audit_db", "# audit_db", "audit_db"),
        ("sandbox_launcher_url", "# sandbox_launcher_url", "sandbox_launcher_url"),
        ("sandbox_token_file", "# sandbox_token_file", "sandbox_token_file"),
        ('["sandbox"]', '["scan", "scan"]', "queues"),
        ('["sandbox"]', "[]", "queues"),
        ('["sandbox"]', '["nope"]', "queues"),
        (
            "max_concurrent_activities",
            "max_concurrent_activities = 0\n# ",
            "max_concurrent_activities",
        ),
        ("queues =", 'otlp_endpoint = "ftp://collector"\nqueues =', "otlp_endpoint"),
        ("queues =", "unknown_field = 1\nqueues =", "unknown_field"),
        ("queues =", 'state_dsn_file = "/nonexistent/dsn"\nqueues =', "state_db"),
    ],
)
def test_an_invalid_configuration_exits_2_naming_the_field(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], old: str, new: str, field: str
) -> None:
    path, token = write_config(tmp_path, extra="max_concurrent_activities = 2")
    path.write_text(path.read_text(encoding="utf-8").replace(old, new, 1), encoding="utf-8")
    assert crossguard_main(["worker", "--config", str(path), "--check-config"]) == 2
    err = capsys.readouterr().err
    assert field in err
    assert token not in err


def test_an_empty_token_file_is_refused_naming_the_field(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path, _ = write_config(tmp_path, token="")
    assert crossguard_main(["worker", "--config", str(path), "--check-config"]) == 2
    assert "sandbox_token_file" in capsys.readouterr().err


def test_worker_help_needs_no_configuration_and_no_server(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as caught:
        crossguard_main(["worker", "--help"])
    assert caught.value.code == 0
    assert "--queues" in capsys.readouterr().out


# ---------------------------------------------------------------- connecting and running


class RecordingWorker:
    built: ClassVar[list[RecordingWorker]] = []
    interrupt: ClassVar[bool] = False

    def __init__(self, client: object, **kwargs: Any) -> None:
        self.client = client
        self.kwargs = kwargs
        RecordingWorker.built.append(self)

    async def run(self) -> None:
        if RecordingWorker.interrupt:
            raise KeyboardInterrupt


def no_checks(config: WorkerConfig) -> tuple[()]:
    return ()


@pytest.fixture(autouse=True)
def reset_recording(monkeypatch: pytest.MonkeyPatch) -> None:
    RecordingWorker.built = []
    RecordingWorker.interrupt = False
    monkeypatch.setattr("temporalio.worker.Worker", RecordingWorker)
    monkeypatch.setattr("crossguard_worker.preflight.start_checks", no_checks)


def test_an_unreachable_server_exits_1_naming_the_address_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path, token = write_config(tmp_path)

    async def refuse(address: str, namespace: str, *_: object) -> object:
        raise OSError(f"refused {address} {namespace} private-detail {token}")

    monkeypatch.setattr(worker_cli, "connect_client", refuse)
    assert crossguard_main(["worker", "--config", str(path)]) == 1
    err = capsys.readouterr().err
    assert err.strip() == "crossguard worker: cannot reach Temporal at 127.0.0.1:7233"
    assert RecordingWorker.built == []


def test_one_worker_per_queue_is_built_with_pool_and_limit_from_one_number(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, _ = write_config(
        tmp_path, queues='["scan", "llm", "sandbox"]', extra="max_concurrent_activities = 3"
    )
    sentinel = object()

    async def connect(address: str, namespace: str, *_: object) -> object:
        return sentinel

    monkeypatch.setattr(worker_cli, "connect_client", connect)
    assert crossguard_main(["worker", "--config", str(path)]) == 0
    assert [w.kwargs["task_queue"] for w in RecordingWorker.built] == [
        QUEUE_NAMES["scan"],
        QUEUE_NAMES["llm"],
        QUEUE_NAMES["sandbox"],
    ]
    for built in RecordingWorker.built:
        assert built.client is sentinel
        assert "workflows" not in built.kwargs
        # amendment 3: as many concurrent activities as threads to run them
        assert built.kwargs["max_concurrent_activities"] == 3
        assert built.kwargs["activity_executor"].size == 3
        names = {a.__name__ for a in built.kwargs["activities"]}
        queue = next(k for k, v in QUEUE_NAMES.items() if v == built.kwargs["task_queue"])
        assert names == {n for n, q in ACTIVITY_QUEUES.items() if q == queue}


def test_an_interrupt_exits_0(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path, _ = write_config(tmp_path, queues='["scan"]')

    async def connect(address: str, namespace: str, *_: object) -> object:
        return object()

    monkeypatch.setattr(worker_cli, "connect_client", connect)
    RecordingWorker.interrupt = True
    assert crossguard_main(["worker", "--config", str(path)]) == 0


def test_the_queues_option_overrides_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, _ = write_config(tmp_path, queues='["scan", "llm", "sandbox"]')

    async def connect(address: str, namespace: str, *_: object) -> object:
        return object()

    monkeypatch.setattr(worker_cli, "connect_client", connect)
    assert crossguard_main(["worker", "--config", str(path), "--queues", "llm"]) == 0
    assert [w.kwargs["task_queue"] for w in RecordingWorker.built] == [QUEUE_NAMES["llm"]]


# ---------------------------------------------------------------- the deps each queue gets


class FakeLauncher:
    """Stands in for ``LauncherSandbox``: records what it was built with and applies nothing."""

    built: ClassVar[list[tuple[str, str]]] = []

    def __new__(cls, url: str, token: str) -> PatchSandboxPort:
        FakeLauncher.built.append((url, token))
        return UnavailableSandbox()


def worker_config(tmp_path: Path) -> tuple[WorkerConfig, str]:
    path, token = write_config(tmp_path, queues='["scan", "llm", "sandbox"]')
    return load_worker_config(path), token


def test_scan_deps_hold_no_other_port(tmp_path: Path) -> None:
    config, _ = worker_config(tmp_path)
    deps = build_queue_deps(config, "scan")
    for access in (deps.github_port, deps.llm_port, deps.sandbox_port, deps.state_store):
        with pytest.raises(PortNotAvailable):
            access()
    assert deps.attempt_lookup() is not None


def test_llm_deps_hold_the_model_provider_only_and_sandbox_deps_the_launcher_only(
    tmp_path: Path,
) -> None:
    config, token = worker_config(tmp_path)
    llm = build_queue_deps(config, "llm")
    assert llm.llm_port() is not None
    for access in (llm.github_port, llm.sandbox_port):
        with pytest.raises(PortNotAvailable):
            access()
    FakeLauncher.built = []
    sandbox = build_queue_deps(config, "sandbox", sandbox=FakeLauncher)
    assert sandbox.sandbox_port() is not None
    assert FakeLauncher.built == [("http://127.0.0.1:8090", token)]
    for access in (sandbox.github_port, sandbox.llm_port):
        with pytest.raises(PortNotAvailable):
            access()


def test_every_queue_the_command_builds_sees_a_live_attempt_and_no_stage_lacks_a_port(
    tmp_path: Path,
) -> None:
    # amendment 6: the deps are built the way the command builds them, over one shared state
    # database, and a review runs across all four queues without PortNotAvailable
    seeded: SeededReview = seeded_review(tmp_path / "seed", marker="marker-91c3e0")
    config, _ = worker_config(tmp_path)
    config = config.model_copy(update={"checkouts_root": tmp_path / "shared-checkouts"})
    FakeLauncher.built = []
    by_queue = {
        queue: ReviewActivities(build_queue_deps(config, queue, sandbox=FakeLauncher))
        for queue in ("scan", "llm", "sandbox")
    }
    db = SqliteDatabase(tmp_path / "state.db")
    state = SqlStateStore(db)
    pr = seeded.pr
    state.begin_attempt(pr.run_id, pr.repo, pr.pr_number, pr.head_sha, pr.attempt, pr.entry)
    store = SqlContentStore(db)
    by_queue["github"] = ReviewActivities(
        deps_for_queue(
            "github",
            store=store,
            audit=LedgerAuditSink(SqliteChainStore(tmp_path / "audit.db")),
            checkouts_root=config.checkouts_root,
            github=seeded.github,
            state=state,
            service=seeded.config,
        )
    )
    refs: dict[str, str] = {"trigger": store.put("pr", codec.dump("pr", seeded.pr))}
    last = "prepare"
    for stage in REVIEW_ORDER:
        method = by_queue[ACTIVITY_QUEUES[stage]].methods()[stage]
        result = method(StageCall(pr.run_id, stage, {k: refs[k] for k in STAGE_REFS[stage]}))
        assert result.status == "completed", stage
        assert result.ref is not None
        refs[STAGE_OUTPUT[stage]] = result.ref
        last = stage
    done = by_queue["github"].finish(StageResult(pr.run_id, last, None, "completed"))
    assert done.status == "completed"
    assert state.in_flight(pr.repo, pr.pr_number) == ()
    assert seeded.github.in_progress == []


def test_a_stage_on_a_worker_whose_attempt_ended_returns_superseded_not_an_error(
    tmp_path: Path,
) -> None:
    config, _ = worker_config(tmp_path)
    scan = ReviewActivities(build_queue_deps(config, "scan"))
    run_id = "pr:example-org/acme-ledger:12:" + "a" * 40 + ":1"
    digest = "0" * 64
    result = scan.scan(StageCall(run_id, "scan", {"context": digest}))
    assert result == StageResult(run_id, "scan", None, "superseded")


def test_the_module_defines_what_the_registry_and_the_command_line_need() -> None:
    assert callable(worker_cli.add_arguments)
    parser = argparse.ArgumentParser()
    worker_cli.add_arguments(parser)
    args = parser.parse_args(["--queues", "scan", "--check-config"])
    assert args.queues == "scan"
    assert args.check_config is True
