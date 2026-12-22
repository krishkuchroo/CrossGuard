"""The subcommand registry, the stub for a missing module, and review with an audit store."""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_cli.main import main
from crossguard_cli.registry import SUBCOMMANDS, Subcommand, load
from crossguard_harness.why import EXIT_NOT_FOUND
from crossguard_testkit.fixtures import PULL_REQUEST_OPENED

CONCLUSIONS = {"success", "failure", "neutral", "action_required"}


def test_review_and_audit_are_registered_and_load() -> None:
    names = {subcommand.name for subcommand in SUBCOMMANDS}
    assert {"review", "audit"} <= names
    for subcommand in SUBCOMMANDS:
        if subcommand.name in {"review", "audit"}:
            assert not isinstance(load(subcommand), str)


def test_a_missing_module_becomes_a_stub(capsys: pytest.CaptureFixture[str]) -> None:
    ghost = Subcommand("ghost", "test only", "crossguard_no_such_module")
    assert main(["ghost"], subcommands=(*SUBCOMMANDS, ghost)) == 2
    assert "crossguard_no_such_module" in capsys.readouterr().err


def test_audit_is_reachable(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["audit", "verify"]) == 2
    assert "CROSSGUARD_AUDIT_DB" in capsys.readouterr().err


def test_review_with_a_store_leaves_a_chain_that_verifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "audit.db"
    monkeypatch.setenv("CROSSGUARD_AUDIT_DB", str(db))
    assert main(["review", "--event", str(PULL_REQUEST_OPENED)]) == 0
    last = capsys.readouterr().out.rstrip().splitlines()[-1]
    assert last.removeprefix("conclusion: ") in CONCLUSIONS
    assert main(["audit", "verify", "--db", str(db)]) == 0
    out = capsys.readouterr().out
    assert "chains:    1 checked, 0 unfinished" in out
    assert "ledger:    1 entries" in out
    assert "result:    intact" in out


def test_a_second_review_against_the_same_store_is_refused_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "audit.db"
    monkeypatch.setenv("CROSSGUARD_AUDIT_DB", str(db))
    assert main(["review", "--event", str(PULL_REQUEST_OPENED)]) == 0
    capsys.readouterr()
    assert main(["review", "--event", str(PULL_REQUEST_OPENED)]) == 2
    err = capsys.readouterr().err
    assert err.startswith("crossguard review: audit store:")
    assert "Traceback" not in err
    assert main(["audit", "verify", "--db", str(db)]) == 0
    assert "result:    intact" in capsys.readouterr().out


def test_review_without_a_store_writes_no_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["review", "--event", str(PULL_REQUEST_OPENED)]) == 0
    assert list(tmp_path.iterdir()) == []


def test_every_registered_subcommand_resolves_and_shows_help(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert {"serve", "harness"} <= {subcommand.name for subcommand in SUBCOMMANDS}
    for subcommand in SUBCOMMANDS:
        assert not isinstance(load(subcommand), str), subcommand.name
        with pytest.raises(SystemExit) as stopped:
            main([subcommand.name, "--help"])
        assert stopped.value.code == 0
    capsys.readouterr()


def test_why_reaches_the_harness_module(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(["why", "--help"])
    assert stopped.value.code == 0
    assert "--session" in capsys.readouterr().out
    unknown = "0" * 32
    assert main(["why", unknown, "--home", str(tmp_path)]) == EXIT_NOT_FOUND
    assert unknown in capsys.readouterr().err
