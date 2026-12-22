"""``crossguard doctor``: exit codes and output, with every probe faked."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from crossguard_cli.main import main
from crossguard_preflight.host import SECRET_FILES
from crossguard_preflight.machine import GB
from crossguard_preflight.testing import fake_probes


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
    monkeypatch.setattr("crossguard_preflight.probes.SYSTEM", fake_probes())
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
