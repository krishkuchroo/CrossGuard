"""``crossguard audit``: exit codes, store resolution order, DSN hiding, anchor and head."""

from __future__ import annotations

import argparse
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from crossguard_audit import (
    ENV_DB,
    ENV_DSN,
    ENV_DSN_FILE,
    LEDGER_CHAIN_ID,
    LedgerAuditSink,
    SqliteChainStore,
)
from crossguard_audit.cli import EXIT_OK, EXIT_PROBLEMS, EXIT_USAGE, add_arguments, run
from crossguard_contracts import AuditEventDraft, Surface

MARKER = "body-marker-" + "z" * 6
CHAIN = "chain-a"


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (ENV_DSN_FILE, ENV_DSN, ENV_DB):
        monkeypatch.delenv(name, raising=False)


def _run(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="crossguard audit")
    add_arguments(parser)
    return run(parser.parse_args(argv))


def _draft(chain_id: str) -> AuditEventDraft:
    return AuditEventDraft(
        ts=datetime.now(UTC),
        surface=Surface.OPERATIONAL,
        trace_id=uuid4().hex,
        span_id=uuid4().hex[:16],
        run_id=chain_id,
        repo="example-org/acme-ledger",
        pr_number=7,
        commit_sha="1" * 40,
        component="test.audit",
        body={"stage": "scan", "note": MARKER},
        chain_id=chain_id,
    )


def _build(path: Path, *, finish: bool = True) -> Path:
    store = SqliteChainStore(path)
    store.ensure_schema()
    sink = LedgerAuditSink(store)
    sink.emit(_draft(CHAIN))
    if finish:
        sink.finish_chain(CHAIN)
    return path


def _fake_dsn() -> str:
    return (
        "postgresql://audit:"
        + "fake-"
        + "p" * 10
        + "@/audit?host=/nonexistent/crossguard-test-socket"
    )


def test_no_store_configured(capsys: pytest.CaptureFixture[str]) -> None:
    assert _run(["verify"]) == EXIT_USAGE
    err = capsys.readouterr().err
    assert "--db" in err
    assert ENV_DB in err


def test_missing_database_is_not_created(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "missing.db"
    assert _run(["verify", "--db", str(missing)]) == EXIT_USAGE
    assert "no audit database" in capsys.readouterr().err
    assert not missing.exists()


def test_intact_store(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = _build(tmp_path / "audit.db")
    assert _run(["verify", "--db", str(db)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "ledger:    1 entries" in out
    assert "chains:    1 checked, 0 unfinished" in out
    assert "result:    intact" in out
    assert MARKER not in out


def test_tampered_store_reports_without_printing_bodies(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _build(tmp_path / "audit.db")
    with sqlite3.connect(db) as conn:
        conn.execute(
            "UPDATE audit_events SET stored = replace(stored, ?, ?) WHERE chain_id = ? AND seq = 0",
            (MARKER, "body-marker-" + "y" * 6, CHAIN),
        )
    assert _run(["verify", "--db", str(db)]) == EXIT_PROBLEMS
    captured = capsys.readouterr()
    assert "chain_broken" in captured.out
    assert MARKER not in captured.out + captured.err
    assert "body-marker-" not in captured.out + captured.err


def test_environment_database_is_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _build(tmp_path / "audit.db")
    monkeypatch.setenv(ENV_DB, str(db))
    assert _run(["verify"]) == EXIT_OK


def test_resolution_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _build(tmp_path / "audit.db")
    monkeypatch.setenv(ENV_DSN, _fake_dsn())
    assert _run(["verify", "--db", str(db)]) == EXIT_OK
    capsys.readouterr()
    monkeypatch.setenv(ENV_DSN_FILE, str(tmp_path / "no-such-file"))
    assert _run(["verify"]) == EXIT_USAGE
    assert ENV_DSN_FILE in capsys.readouterr().err


def test_dsn_is_never_printed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    dsn = _fake_dsn()
    monkeypatch.setenv(ENV_DSN, dsn)
    assert _run(["verify"]) == EXIT_USAGE
    captured = capsys.readouterr()
    assert "fake-" not in captured.out + captured.err
    monkeypatch.delenv(ENV_DSN)
    secret = tmp_path / "dsn"
    secret.write_text(dsn + "\n", encoding="utf-8")
    monkeypatch.setenv(ENV_DSN_FILE, str(secret))
    assert _run(["verify"]) == EXIT_USAGE
    captured = capsys.readouterr()
    assert "fake-" not in captured.out + captured.err


def test_argv_refuses_a_dsn() -> None:
    with pytest.raises(SystemExit) as raised:
        _run(["verify", "--dsn", "x"])
    assert raised.value.code == 2


def test_anchor_then_verify_with_anchors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _build(tmp_path / "audit.db")
    anchors = tmp_path / "anchors"
    assert _run(["anchor", "--db", str(db), "--anchors", str(anchors)]) == EXIT_OK
    assert "anchored ledger seq 0" in capsys.readouterr().out
    assert _run(["anchor", "--db", str(db), "--anchors", str(anchors)]) == EXIT_OK
    assert "already anchored at ledger seq 0" in capsys.readouterr().out
    assert _run(["verify", "--db", str(db), "--anchors", str(anchors)]) == EXIT_OK
    assert "anchors:   1 checked" in capsys.readouterr().out
    with sqlite3.connect(db) as conn:
        conn.execute("DELETE FROM audit_events WHERE chain_id = ? AND seq = 0", (LEDGER_CHAIN_ID,))
    assert _run(["verify", "--db", str(db), "--anchors", str(anchors)]) == EXIT_PROBLEMS
    assert "anchor_beyond_ledger" in capsys.readouterr().out
    plain = tmp_path / "plain"
    plain.mkdir()
    assert _run(["verify", "--db", str(db), "--anchors", str(plain)]) == EXIT_USAGE


def test_head(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = _build(tmp_path / "audit.db")
    assert _run(["head", "--db", str(db)]) == EXIT_OK
    assert "ledger head: seq 0" in capsys.readouterr().out
    empty = tmp_path / "empty.db"
    SqliteChainStore(empty).ensure_schema()
    assert _run(["head", "--db", str(empty)]) == EXIT_OK
    assert "ledger is empty" in capsys.readouterr().out
