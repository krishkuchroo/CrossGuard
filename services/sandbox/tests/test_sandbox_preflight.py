"""The launcher's checks, and that it runs them before it listens. No Docker is asked."""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from pathlib import Path

import pytest

from crossguard_cli.main import main
from crossguard_preflight.core import Check, Finding, as_json, fail, ok, render, run_checks
from crossguard_preflight.probes import CommandResult, Probes
from crossguard_preflight.testing import fake_probes
from crossguard_sandbox import preflight
from crossguard_sandbox.config import LauncherConfig


@pytest.fixture
def config(tmp_path: Path) -> LauncherConfig:
    (tmp_path / "token").write_text(secrets.token_hex(32), encoding="utf-8")
    return LauncherConfig(token_file=tmp_path / "token", docker_path="/opt/docker")


def findings(config: LauncherConfig, probes: Probes) -> dict[str, Finding]:
    results = run_checks(preflight.launcher_checks(config, probes=probes))
    return {result.name: result.finding for result in results}


def test_a_complete_launcher_has_no_problem(config: LauncherConfig) -> None:
    fine = fake_probes()
    asked: list[str] = []

    def run(argv: Sequence[str], seconds: float) -> CommandResult:
        asked.append(argv[0])
        return fine.run(argv, seconds)

    found = findings(config, fake_probes(run=run))
    assert {finding.status for finding in found.values()} == {"ok"}
    assert set(asked) == {"/opt/docker"}


def test_without_docker_it_fails_and_a_missing_base_image_is_a_warning(
    config: LauncherConfig,
) -> None:
    found = findings(config, fake_probes(run=lambda argv, seconds: CommandResult(1, "")))
    assert found["docker daemon"].status == "fail"
    assert found["base image"].status == "warn"
    assert found["base image"].fix == f"docker pull {config.base_image}"


def test_a_short_token_is_a_failure_that_does_not_show_it(config: LauncherConfig) -> None:
    marker = secrets.token_hex(8)
    config.token_file.write_text(marker, encoding="utf-8")
    results = run_checks(preflight.launcher_checks(config, probes=fake_probes()))
    shown = render(results) + as_json(results)
    assert "[FAIL] launcher token" in shown
    assert str(config.token_file) in shown
    assert marker not in shown


def test_the_launcher_checks_itself_before_it_listens(
    tmp_path: Path,
    config: LauncherConfig,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "sandbox.toml"
    path.write_text(f'token_file = "{config.token_file}"\n', encoding="utf-8")
    done: list[str] = []
    finding = fail("something is gone", "put it back")

    def checks(config: LauncherConfig) -> tuple[Check, ...]:
        done.append("checked")
        return (Check("part", lambda: finding),)

    def serve(*args: object, **kwargs: object) -> None:
        done.append("listening")

    monkeypatch.setattr(preflight, "launcher_checks", checks)
    monkeypatch.setattr("uvicorn.run", serve)
    assert main(["sandbox-launcher", "--config", str(path)]) == 1
    assert done == ["checked"]
    err = capsys.readouterr().err
    assert "[FAIL] part: something is gone" in err
    assert "fix: put it back" in err
    finding = ok("there")
    assert main(["sandbox-launcher", "--config", str(path)]) == 0
    assert done == ["checked", "checked", "listening"]
    done.clear()
    assert main(["sandbox-launcher", "--config", str(path), "--check-config"]) == 0
    assert done == []
