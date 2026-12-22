"""The checks of each worker queue, and that the command runs them before it connects."""

from __future__ import annotations

import secrets
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from crossguard_cli.main import main
from crossguard_pipeline.scanning.model import TOOL_PINS
from crossguard_preflight.core import Check, Finding, as_json, fail, ok, render, run_checks
from crossguard_preflight.probes import Probes
from crossguard_preflight.testing import fake_probes
from crossguard_worker import cli as worker_cli
from crossguard_worker import preflight
from crossguard_worker.config import WorkerConfig

CHECKOUTS = {"scan": "checkouts writable", "llm": "checkouts readable"}
CHECKOUTS["sandbox"] = CHECKOUTS["llm"]


@pytest.fixture
def config(tmp_path: Path) -> WorkerConfig:
    (tmp_path / "work").mkdir()
    (tmp_path / "token").write_text(secrets.token_hex(32), encoding="utf-8")
    return WorkerConfig(
        checkouts_root=tmp_path / "work",
        state_db=tmp_path / "state.db",
        audit_db=tmp_path / "audit.db",
        sandbox_launcher_url="http://launcher:8090",
        sandbox_token_file=tmp_path / "token",
    )


def findings(config: WorkerConfig, queue: str, probes: Probes) -> dict[str, Finding]:
    results = run_checks(preflight.worker_checks(config, queue, probes=probes))
    return {result.name: result.finding for result in results}


def test_the_scanners_must_have_the_pinned_versions(config: WorkerConfig) -> None:
    found = findings(config, "scan", fake_probes(versions=TOOL_PINS))
    assert {finding.status for finding in found.values()} == {"ok"}
    for tool, pin in TOOL_PINS.items():
        other = findings(config, "scan", fake_probes(versions={**TOOL_PINS, tool: "0.1.2"}))
        assert [name for name, f in other.items() if f.status == "fail"] == [tool]
        assert tool in other[tool].what
        assert pin in other[tool].what


def test_the_model_worker_needs_the_proxy_once_it_has_a_token(
    config: WorkerConfig, tmp_path: Path
) -> None:
    marker = secrets.token_hex(12)
    token = tmp_path / "model-token"
    token.write_text(marker, encoding="utf-8")
    environ: dict[str, str] = {preflight.MODEL_TOKEN_ENV: str(token)}
    found = findings(config, "llm", fake_probes(environ=environ))
    assert found["proxy"].status == "fail"
    assert found["model token"].status == "ok"
    environ["https_proxy"] = f"http://user:{marker}@proxy.example:8888"
    results = run_checks(
        preflight.worker_checks(config, "llm", probes=fake_probes(environ=environ))
    )
    shown = render(results) + as_json(results)
    assert "FAIL" not in shown
    assert "proxy.example:8888" in shown
    assert marker not in shown
    old = findings(config, "llm", fake_probes(environ=environ, versions={"claude": "2.1.313"}))
    assert old["claude"].status == "fail"


def test_without_a_model_token_there_is_one_warning(config: WorkerConfig) -> None:
    found = findings(config, "llm", fake_probes())
    warnings = [name for name, f in found.items() if f.status == "warn"]
    assert warnings == ["model provider"]
    assert "unavailable" in found["model provider"].what
    assert found["local model"].status == "skipped"


def test_the_sandbox_worker_asks_for_the_launcher(config: WorkerConfig) -> None:
    def connect(host: str, port: int, seconds: float) -> bool:
        return host != "launcher"

    assert findings(config, "sandbox", fake_probes())["launcher"].status == "ok"
    found = findings(config, "sandbox", fake_probes(connect=connect))
    assert found["launcher"].status == "fail"
    assert "launcher:8090" in found["launcher"].what
    assert found["temporal"].status == "ok"


def test_only_the_scan_queue_needs_to_write_to_the_checkouts(config: WorkerConfig) -> None:
    probes = fake_probes(versions=TOOL_PINS)
    config.checkouts_root.chmod(0o500)
    for queue, name in CHECKOUTS.items():
        expected = "fail" if queue == "scan" else "ok"
        assert findings(config, queue, probes)[name].status == expected, queue
    config.checkouts_root.chmod(0o700)
    config.checkouts_root.rmdir()
    for queue, name in CHECKOUTS.items():
        assert findings(config, queue, probes)[name].status == "fail", queue


def test_a_worker_on_several_queues_runs_a_shared_check_once(config: WorkerConfig) -> None:
    names = [check.name for check in preflight.start_checks(config, probes=fake_probes())]
    assert len(names) == len(set(names))
    assert {"git", "launcher", "model provider", *CHECKOUTS.values()} <= set(names)
    scan = config.model_copy(update={"queues": ("scan",)})
    assert "launcher" not in {check.name for check in preflight.start_checks(scan)}


# ---------------------------------------------------------------- at start


def write_config(tmp_path: Path, values: Mapping[str, object]) -> Path:
    path = tmp_path / "worker.toml"
    path.write_text(
        'queues = ["scan"]\n' + "".join(f'{key} = "{value}"\n' for key, value in values.items()),
        encoding="utf-8",
    )
    return path


def test_the_worker_checks_itself_before_it_connects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write_config(
        tmp_path,
        {
            "checkouts_root": tmp_path / "work",
            "state_db": tmp_path / "state.db",
            "audit_db": tmp_path / "audit.db",
        },
    )
    done: list[str] = []
    finding = fail("something is gone", "put it back")

    def checks(config: WorkerConfig) -> tuple[Check, ...]:
        done.append("checked")
        return (Check("part", lambda: finding),)

    async def connect(address: str, namespace: str, *_: object) -> object:
        done.append("connected")
        return object()

    class Worker:
        def __init__(self, client: object, **kwargs: Any) -> None:
            pass

        async def run(self) -> None:
            pass

    monkeypatch.setattr(preflight, "start_checks", checks)
    monkeypatch.setattr(worker_cli, "connect_client", connect)
    monkeypatch.setattr("temporalio.worker.Worker", Worker)
    assert main(["worker", "--config", str(path)]) == 1
    assert done == ["checked"]
    err = capsys.readouterr().err
    assert "[FAIL] part: something is gone" in err
    assert "fix: put it back" in err
    finding = ok("there")
    assert main(["worker", "--config", str(path)]) == 0
    assert done == ["checked", "checked", "connected"]
    done.clear()
    assert main(["worker", "--config", str(path), "--check-config"]) == 0
    assert done == []
