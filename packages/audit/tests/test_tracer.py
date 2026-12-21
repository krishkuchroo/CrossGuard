"""Tracer: two drafts through LedgerAuditSink over SQLite, finish, verify from stored text."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from pydantic import JsonValue

from crossguard_audit import LEDGER_CHAIN_ID, LedgerAuditSink, SqliteChainStore
from crossguard_contracts import AuditEventDraft, Surface, verify_stored_chain

CHAIN = "pr:example-org/acme-ledger:7:" + "1" * 40 + ":1"


def _keep(draft: AuditEventDraft) -> AuditEventDraft:
    return draft


def _draft(body: dict[str, JsonValue]) -> AuditEventDraft:
    return AuditEventDraft(
        ts=datetime.now(UTC),
        surface=Surface.OPERATIONAL,
        trace_id=uuid4().hex,
        span_id=uuid4().hex[:16],
        run_id=CHAIN,
        repo="example-org/acme-ledger",
        pr_number=7,
        commit_sha="1" * 40,
        component="pipeline.oneshot",
        body=body,
        chain_id=CHAIN,
    )


def test_two_events_finish_and_verify(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    sink = LedgerAuditSink(SqliteChainStore(db), redact=_keep)
    first = sink.emit(_draft({"stage": "scan", "status": "completed"}))
    second = sink.emit(_draft({"stage": "gate", "status": "completed"}))
    assert (first.seq, second.seq) == (0, 1)
    assert first.prev_hash is None
    assert second.prev_hash == first.hash

    entry = sink.finish_chain(CHAIN)
    assert entry.chain_id == LEDGER_CHAIN_ID
    assert entry.seq == 0
    assert entry.links[0].hash == second.hash
    assert entry.body["head_seq"] == 1
    assert entry.body["event_count"] == 2

    assert verify_stored_chain(sink.stored(CHAIN))
    assert verify_stored_chain(sink.ledger_stored())
    assert sink.ledger_head() == entry.hash

    reopened = LedgerAuditSink(SqliteChainStore(db), redact=_keep)
    assert reopened.stored(CHAIN) == sink.stored(CHAIN)
    assert reopened.ledger_stored() == sink.ledger_stored()
    assert reopened.ledger_head() == entry.hash
