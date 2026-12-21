"""verify_store: each kind of tampering is reported; unfinished chains are information."""

from __future__ import annotations

import ast
import inspect
import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

import crossguard_audit.verify as verify_module
from crossguard_audit import (
    LEDGER_CHAIN_ID,
    AnchorRecord,
    LedgerAuditSink,
    ProblemKind,
    SqliteChainStore,
    VerifyReport,
    build_ledger_entry,
    first_bad_position,
    verify_store,
)
from crossguard_contracts import AuditEventDraft, Surface, seal_event

A, B, C = "chain-a", "chain-b", "chain-c"


def _draft(chain_id: str, chain_body: dict[str, str] | None = None) -> AuditEventDraft:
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
        body=dict(chain_body or {"stage": "scan", "status": "completed"}),
        chain_id=chain_id,
    )


def _build(path: Path) -> tuple[SqliteChainStore, LedgerAuditSink]:
    """Chain A (3 events) and B (2) finished in that order, chain C (2) left unfinished."""
    store = SqliteChainStore(path)
    sink = LedgerAuditSink(store)
    for chain_id, count in ((A, 3), (B, 2), (C, 2)):
        for _ in range(count):
            sink.emit(_draft(chain_id))
    sink.finish_chain(A)
    sink.finish_chain(B)
    return store, sink


@pytest.fixture
def built(tmp_path: Path) -> tuple[Path, SqliteChainStore, LedgerAuditSink]:
    db = tmp_path / "audit.db"
    store, sink = _build(db)
    return db, store, sink


def _sql(db: Path, statement: str, params: tuple[object, ...] = ()) -> None:
    with closing(sqlite3.connect(db)) as conn:
        conn.execute(statement, params)
        conn.commit()


def _kinds(report: VerifyReport) -> list[ProblemKind]:
    return [p.kind for p in report.problems]


def _anchors(sink: LedgerAuditSink) -> tuple[AnchorRecord, ...]:
    out: list[AnchorRecord] = []
    for text in sink.ledger_stored():
        fields = json.loads(text)
        out.append(
            AnchorRecord(
                ledger_seq=fields["seq"],
                ledger_hash=fields["hash"],
                event_id=fields["event_id"],
                anchored_at="2026-12-20T00:00:00+00:00",
            )
        )
    return tuple(out)


def test_intact_store(built: tuple[Path, SqliteChainStore, LedgerAuditSink]) -> None:
    _db, store, _sink = built
    report = verify_store(store)
    assert report.ok
    assert report.problems == ()
    assert report.chains_checked == 3
    assert report.ledger_entries == 2
    assert report.unfinished_chains == (C,)
    assert report.events_checked == 9
    assert report.anchors_checked == 0


def test_edited_event(built: tuple[Path, SqliteChainStore, LedgerAuditSink]) -> None:
    db, store, _sink = built
    text = store.stored(A)[1]
    assert '"status":"completed"' in text
    _sql(
        db,
        "UPDATE audit_events SET stored = ? WHERE chain_id = ? AND seq = 1",
        (text.replace('"status":"completed"', '"status":"failed"'), A),
    )
    report = verify_store(store)
    assert not report.ok
    assert _kinds(report) == [ProblemKind.CHAIN_BROKEN]
    (problem,) = report.problems
    assert problem.chain_id == A
    assert "position 1" in problem.detail


def test_deleted_event(built: tuple[Path, SqliteChainStore, LedgerAuditSink]) -> None:
    db, store, _sink = built
    _sql(db, "DELETE FROM audit_events WHERE chain_id = ? AND seq = 1", (A,))
    report = verify_store(store)
    broken = [p for p in report.problems if p.kind is ProblemKind.CHAIN_BROKEN]
    assert [(p.chain_id, "position 1" in p.detail) for p in broken] == [(A, True)]


def test_deleted_chain(built: tuple[Path, SqliteChainStore, LedgerAuditSink]) -> None:
    db, store, _sink = built
    _sql(db, "DELETE FROM audit_events WHERE chain_id = ?", (A,))
    _sql(db, "DELETE FROM audit_chains WHERE chain_id = ?", (A,))
    report = verify_store(store)
    assert [(p.kind, p.chain_id) for p in report.problems] == [
        (ProblemKind.LEDGER_CHAIN_MISSING, A)
    ]


def test_truncated_finished_chain(built: tuple[Path, SqliteChainStore, LedgerAuditSink]) -> None:
    db, store, _sink = built
    _sql(db, "DELETE FROM audit_events WHERE chain_id = ? AND seq = 2", (A,))
    report = verify_store(store)
    assert [(p.kind, p.chain_id) for p in report.problems] == [
        (ProblemKind.LEDGER_HEAD_MISMATCH, A)
    ]


def test_deleted_ledger_tail_is_seen_only_with_an_anchor(
    built: tuple[Path, SqliteChainStore, LedgerAuditSink],
) -> None:
    db, store, sink = built
    anchors = _anchors(sink)
    _sql(db, "DELETE FROM audit_events WHERE chain_id = ? AND seq = 1", (LEDGER_CHAIN_ID,))
    with_anchor = verify_store(store, anchors)
    assert ProblemKind.ANCHOR_BEYOND_LEDGER in _kinds(with_anchor)
    assert not with_anchor.ok
    without = verify_store(store)
    assert without.ok
    assert B in without.unfinished_chains


def test_rewritten_ledger_is_caught_by_the_anchor(
    built: tuple[Path, SqliteChainStore, LedgerAuditSink], tmp_path: Path
) -> None:
    _db, _store, sink = built
    anchors = _anchors(sink)
    other_store, _other_sink = _build(tmp_path / "other.db")
    report = verify_store(other_store, anchors)
    assert set(_kinds(report)) == {ProblemKind.ANCHOR_MISMATCH}
    assert report.anchors_checked == 2


def _insert_ledger_event(db: Path, stored_text: str, seq: int, event_id: str, hash_: str) -> None:
    _sql(
        db,
        "INSERT INTO audit_events (chain_id, seq, event_id, hash, stored) VALUES (?, ?, ?, ?, ?)",
        (LEDGER_CHAIN_ID, seq, event_id, hash_, stored_text),
    )


def test_duplicate_ledger_entry(built: tuple[Path, SqliteChainStore, LedgerAuditSink]) -> None:
    db, store, sink = built
    head = store.head(A)
    assert head is not None
    ledger = sink.ledger_stored()
    extra = build_ledger_entry(head, store.stored(A)[-1], len(ledger), sink.ledger_head())
    _insert_ledger_event(db, extra.to_stored_json(), extra.seq, str(extra.event_id), extra.hash)
    report = verify_store(store)
    assert [(p.kind, p.chain_id) for p in report.problems] == [
        (ProblemKind.DUPLICATE_LEDGER_ENTRY, A)
    ]


def test_malformed_ledger_entry(built: tuple[Path, SqliteChainStore, LedgerAuditSink]) -> None:
    db, store, sink = built
    draft = _draft(LEDGER_CHAIN_ID, {"kind": "other"})
    odd = seal_event(draft, seq=len(sink.ledger_stored()), prev_hash=sink.ledger_head())
    _insert_ledger_event(db, odd.to_stored_json(), odd.seq, str(odd.event_id), odd.hash)
    report = verify_store(store)
    assert _kinds(report) == [ProblemKind.LEDGER_ENTRY_MALFORMED]


def test_ledger_broken(built: tuple[Path, SqliteChainStore, LedgerAuditSink]) -> None:
    db, store, sink = built
    text = sink.ledger_stored()[0]
    _sql(
        db,
        "UPDATE audit_events SET stored = ? WHERE chain_id = ? AND seq = 0",
        (text.replace('"component":"audit.ledger"', '"component":"audit.ledgex"'), LEDGER_CHAIN_ID),
    )
    report = verify_store(store)
    assert _kinds(report) == [ProblemKind.LEDGER_BROKEN]


def test_first_bad_position_matches_a_linear_scan(
    built: tuple[Path, SqliteChainStore, LedgerAuditSink],
) -> None:
    _db, store, _sink = built
    stored = list(store.stored(A))
    assert first_bad_position(stored) is None
    assert first_bad_position(()) is None
    for index in range(len(stored)):
        broken = list(stored)
        broken[index] = broken[index].replace('"status":"completed"', '"status":"failed"')
        assert first_bad_position(broken) == index


def test_verification_reads_stored_text_only() -> None:
    tree = ast.parse(inspect.getsource(verify_module))
    attributes = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    assert not attributes & {"model_validate", "model_validate_json", "head"}
    assert not names & {"AuditEvent", "AuditEventDraft"}


def test_problem_details_hold_no_event_body(
    built: tuple[Path, SqliteChainStore, LedgerAuditSink],
) -> None:
    db, store, _sink = built
    _sql(db, "DELETE FROM audit_events WHERE chain_id = ? AND seq = 2", (A,))
    _sql(db, "DELETE FROM audit_events WHERE chain_id = ? AND seq = 1", (B,))
    report = verify_store(store)
    assert report.problems
    for problem in report.problems:
        assert "scan" not in problem.detail
        assert "completed" not in problem.detail


@pytest.mark.xfail(
    strict=True,
    reason=(
        "known gap: an unfinished chain has no ledger entry, so truncating it is not "
        "detected (tamper-evident, not tamper-proof)"
    ),
)
def test_truncated_unfinished_chain_is_not_detected(
    built: tuple[Path, SqliteChainStore, LedgerAuditSink],
) -> None:
    db, store, _sink = built
    _sql(db, "DELETE FROM audit_events WHERE chain_id = ? AND seq = 1", (C,))
    assert not verify_store(store).ok


def test_chain_filed_under_another_key(
    built: tuple[Path, SqliteChainStore, LedgerAuditSink],
) -> None:
    db, store, _sink = built
    moved = "pr:example-org/acme-ledger:99:moved:1"
    _sql(db, "UPDATE audit_events SET chain_id = ? WHERE chain_id = ?", (moved, C))
    _sql(db, "UPDATE audit_chains SET chain_id = ? WHERE chain_id = ?", (moved, C))
    report = verify_store(store)
    broken = [p for p in report.problems if p.kind is ProblemKind.CHAIN_BROKEN]
    assert [p.chain_id for p in broken] == [moved]
