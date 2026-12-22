"""``crossguard doctor``: exit codes and output, with every probe faked."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from crossguard_cli.doctor import harness_checks
from crossguard_cli.main import main
from crossguard_harness.claude import MIN_CLAUDE_VERSION
from crossguard_harness.install import InstallRecord, workspace_id, write_install_record
from crossguard_pipeline.scanning.model import TOOL_PINS
from crossguard_preflight.core import Finding, run_checks
from crossguard_preflight.host import SECRET_FILES
from crossguard_preflight.machine import GB
from crossguard_preflight.testing import fake_probes
from crossguard_worker.preflight import MIN_CLAUDE


@pytest.fixture(autouse=True)
def machine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A machine on which everything is fine; the directory of its secret files."""
    folder = tmp_path / "secrets"
    folder.mkdir()
    for name in SECRET_FILES:
        (folder / name).write_text("placeholder", encoding="utf-8")
        (folder / name).chmod(0o600)
    monkeypatch.setenv("CROSSGUARD_SECRETS_DIR", str(folder))
    monkeypatch.delenv("CROSSGUARD_OLLAMA_URL", raising=False)
    monkeypatch.delenv("CROSSGUARD_OLLAMA_MODEL", raising=False)
    for name in ("CROSSGUARD_CONFIG", "CROSSGUARD_WORKER_CONFIG", "CROSSGUARD_SANDBOX_CONFIG"):
        monkeypatch.setenv(name, str(tmp_path / "absent" / name))
    monkeypatch.delenv("CROSSGUARD_HOME", raising=False)
    monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN_FILE", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setattr("crossguard_preflight.probes.SYSTEM", fake_probes(versions=TOOL_PINS))
    return folder


def test_a_complete_machine_exits_0(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "[ok] docker daemon" in out
    assert "[skipped] local model" in out
    assert "FAIL" not in out


def test_a_failure_exits_1_with_its_fix_and_a_warning_exits_0(
    machine: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (machine / "smee-url").unlink()
    assert main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert "[FAIL] smee-url" in out
    assert "fix: make a channel" in out
    (machine / "smee-url").write_text("placeholder", encoding="utf-8")
    (machine / "smee-url").chmod(0o600)
    low = fake_probes(disk_free=lambda path: 15 * GB)
    monkeypatch.setattr("crossguard_preflight.probes.SYSTEM", low)
    assert main(["doctor"]) == 0
    assert "[warn] disk" in capsys.readouterr().out


def test_json_output_parses(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["doctor", "--json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert {"name", "status", "what", "fix"} == set(parsed[0])


def test_an_unknown_role_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(["doctor", "--role", "nobody"])
    assert stopped.value.code == 2
    assert "nobody" in capsys.readouterr().err


def test_the_ollama_options_reach_the_check(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    asked: list[str] = []

    def get_json(url: str, seconds: float) -> object:
        asked.append(url)
        return {"models": [{"name": "small", "size": GB}]}

    monkeypatch.setattr("crossguard_preflight.probes.SYSTEM", fake_probes(get_json=get_json))
    monkeypatch.setenv("CROSSGUARD_OLLAMA_MODEL", "small")
    assert main(["doctor", "--ollama-url", "http://127.0.0.1:11434"]) == 0
    assert asked == ["http://127.0.0.1:11434/api/tags"]
    assert "[ok] local model" in capsys.readouterr().out


# ---------------------------------------------------------------- the roles of the services


def worker_config(tmp_path: Path, queues: str = '["scan", "llm"]') -> Path:
    (tmp_path / "work").mkdir(exist_ok=True)
    path = tmp_path / "worker.toml"
    path.write_text(
        f'queues = {queues}\ncheckouts_root = "{tmp_path / "work"}"\n'
        f'state_db = "{tmp_path / "state.db"}"\naudit_db = "{tmp_path / "audit.db"}"\n',
        encoding="utf-8",
    )
    return path


def test_a_worker_role_reads_its_configuration(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = str(worker_config(tmp_path))
    assert main(["doctor", "--role", "scan", "--config", path]) == 0
    assert "[ok] gitleaks" in capsys.readouterr().out
    assert main(["doctor", "--role", "llm", "--config", path]) == 0
    assert "[warn] model provider" in capsys.readouterr().out
    # the file names no launcher, so it cannot serve this role
    assert main(["doctor", "--role", "sandbox", "--config", path]) == 2
    assert "sandbox_launcher_url" in capsys.readouterr().err


def test_the_launcher_role(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "token").write_text("t" * 32, encoding="utf-8")
    path = tmp_path / "sandbox.toml"
    path.write_text(f'token_file = "{tmp_path / "token"}"\n', encoding="utf-8")
    assert main(["doctor", "--role", "launcher", "--config", str(path)]) == 0
    assert "[ok] base image" in capsys.readouterr().out


@pytest.mark.parametrize("role", ["api", "scan", "launcher"])
def test_one_role_without_a_usable_configuration_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], role: str
) -> None:
    assert main(["doctor", "--role", role]) == 2
    assert "cannot read the configuration file" in capsys.readouterr().err
    broken = tmp_path / "broken.toml"
    broken.write_text("unknown_field = 1\n", encoding="utf-8")
    assert main(["doctor", "--role", role, "--config", str(broken)]) == 2
    assert "unknown_field" in capsys.readouterr().err


def test_a_configuration_file_needs_a_role_that_reads_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = str(worker_config(tmp_path))
    assert main(["doctor", "--config", path]) == 2
    assert main(["doctor", "--role", "all", "--config", path]) == 2
    assert "--config" in capsys.readouterr().err


def test_every_role_skips_what_is_not_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CROSSGUARD_WORKER_CONFIG", str(worker_config(tmp_path)))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert main(["doctor", "--role", "all"]) == 1
    out = capsys.readouterr().out
    for line in (
        "[ok] host: docker daemon",
        "[skipped] api: configuration",
        "[ok] scan: gitleaks",
        "[skipped] sandbox: configuration",
        "[skipped] launcher: configuration",
        "[FAIL] harness: opa",
    ):
        assert line in out


# ---------------------------------------------------------------- the harness


def test_the_floor_for_claude_is_the_same_in_the_worker_and_the_harness() -> None:
    assert MIN_CLAUDE_VERSION == MIN_CLAUDE


def harness_findings(tmp_path: Path, version: str) -> dict[str, Finding]:
    tools = tmp_path / "tools"
    tools.mkdir(exist_ok=True)
    for name in ("opa", "claude"):
        (tools / name).write_text(f"#!/bin/sh\necho '{version} (Claude Code)'\n", encoding="utf-8")
        (tools / name).chmod(0o755)
    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    checks = harness_checks({"PATH": str(tools)}, str(tmp_path / "home"), str(workspace))
    return {result.name: result.finding for result in run_checks(checks)}


def test_an_old_claude_and_a_missing_install_record_are_failures(tmp_path: Path) -> None:
    found = harness_findings(tmp_path, "2.1.313")
    assert found["opa"].status == "ok"
    assert found["claude"].status == "fail"
    assert "2.1.313" in found["claude"].what
    assert found["install record"].status == "fail"
    assert "crossguard harness init --profile <name>" in found["install record"].fix
    assert harness_findings(tmp_path, "2.1.314")["claude"].status == "ok"


def test_an_install_record_is_read_and_a_damaged_one_is_not_quoted(tmp_path: Path) -> None:
    workspace = str(tmp_path / "workspace")
    record = InstallRecord(
        record_version=1,
        workspace_root=workspace,
        workspace_id=workspace_id(workspace),
        profile_name="default",
        manifest_ref="main",
        manifest_commit="a" * 40,
        manifest_digest="b" * 64,
        toolchain_dirs=(),
        platform="darwin",
        sandbox_digest="c" * 64,
        expansion_digest="d" * 64,
        claude_path="/x/claude",
        claude_version="2.1.314",
        created_at="2026-12-21T00:00:00Z",
        probes=(),
    )
    path = Path(write_install_record(str(tmp_path / "home" / ".config" / "crossguard"), record))
    found = harness_findings(tmp_path, "2.1.314")["install record"]
    assert found.status == "ok"
    assert "default" in found.what
    path.write_text('{"private-detail": 1}', encoding="utf-8")
    found = harness_findings(tmp_path, "2.1.314")["install record"]
    assert found.status == "fail"
    assert "--profile default" in found.fix
    assert "private-detail" not in found.what + found.fix
