"""Store suite: the same behaviour from the memory store and the SQLite store."""

from __future__ import annotations

import re
import threading
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import JsonValue

from crossguard_audit import (
    LEDGER_CHAIN_ID,
    AuditError,
    ChainFinishedError,
    ChainStore,
    EmptyChainError,
    LedgerAuditSink,
    ReservedChainError,
    SqliteChainStore,
)
from crossguard_audit._sql import SCHEMA_STATEMENTS
from crossguard_contracts import (
    AuditEvent,
    AuditEventDraft,
    Surface,
    seal_event,
    verify_stored_chain,
)


def _draft(chain_id: str, body: dict[str, JsonValue] | None = None) -> AuditEventDraft:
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
        body=body if body is not None else {"stage": "scan", "status": "completed"},
        chain_id=chain_id,
    )


def _keep(draft: AuditEventDraft) -> AuditEventDraft:
    return draft


def _sink(store: ChainStore) -> LedgerAuditSink:
    return LedgerAuditSink(store, redact=_keep)


def test_three_emits_link(store: ChainStore) -> None:
    sink = _sink(store)
    events = [sink.emit(_draft("chain-a")) for _ in range(3)]
    assert [e.seq for e in events] == [0, 1, 2]
    assert events[0].prev_hash is None
    assert events[1].prev_hash == events[0].hash
    assert events[2].prev_hash == events[1].hash
    assert verify_stored_chain(store.stored("chain-a"))
    head = store.head("chain-a")
    assert head is not None
    assert head.seq == 2
    assert head.hash == events[2].hash
    assert head.event_id == str(events[2].event_id)
    assert head.finished is False


def test_two_chains_are_independent(store: ChainStore) -> None:
    sink = _sink(store)
    first_a = sink.emit(_draft("chain-a"))
    first_b = sink.emit(_draft("chain-b"))
    assert first_a.seq == 0
    assert first_b.seq == 0
    sink.finish_chain("chain-a")
    assert sink.chain_ids() == ("chain-a", "chain-b")
    assert LEDGER_CHAIN_ID in store.chain_ids()


def test_reserved_chain_is_refused(store: ChainStore) -> None:
    sink = _sink(store)
    with pytest.raises(ReservedChainError):
        sink.emit(_draft(LEDGER_CHAIN_ID))
    assert store.stored(LEDGER_CHAIN_ID) == ()

    calls: list[int] = []

    def seal(seq: int, prev_hash: str | None) -> AuditEvent:
        calls.append(seq)
        return seal_event(_draft(LEDGER_CHAIN_ID), seq=seq, prev_hash=prev_hash)

    with pytest.raises(ReservedChainError):
        store.append(LEDGER_CHAIN_ID, seal)
    assert calls == []
    assert store.stored(LEDGER_CHAIN_ID) == ()
    with pytest.raises(ReservedChainError):
        sink.finish_chain(LEDGER_CHAIN_ID)


def test_finished_chain_is_refused(store: ChainStore) -> None:
    sink = _sink(store)
    sink.emit(_draft("chain-a"))
    sink.finish_chain("chain-a")
    with pytest.raises(ChainFinishedError):
        sink.emit(_draft("chain-a"))
    assert len(store.stored("chain-a")) == 1


def test_finish_appends_one_ledger_entry(store: ChainStore) -> None:
    sink = _sink(store)
    sink.emit(_draft("chain-a"))
    head_event = sink.emit(_draft("chain-a"))
    entry = sink.finish_chain("chain-a")
    assert entry.body == {
        "kind": "chain_finished",
        "chain_id": "chain-a",
        "head_seq": 1,
        "head_hash": head_event.hash,
        "event_count": 2,
    }
    assert len(entry.links) == 1
    link = entry.links[0]
    assert (link.chain_id, link.event_id, link.hash) == (
        "chain-a",
        head_event.event_id,
        head_event.hash,
    )
    assert entry.trace_id == head_event.trace_id
    assert entry.run_id == head_event.run_id
    assert entry.repo == head_event.repo
    assert entry.pr_number == head_event.pr_number
    assert entry.commit_sha == head_event.commit_sha
    assert entry.parent_span_id == head_event.span_id
    assert re.fullmatch(r"[0-9a-f]{16}", entry.span_id)
    assert entry.component == "audit.ledger"
    assert entry.surface is Surface.OPERATIONAL
    assert entry.chain_id == LEDGER_CHAIN_ID
    assert verify_stored_chain(sink.ledger_stored())
    finished = store.head("chain-a")
    assert finished is not None
    assert finished.finished is True


def test_finish_is_idempotent(store: ChainStore) -> None:
    sink = _sink(store)
    sink.emit(_draft("chain-a"))
    first = sink.finish_chain("chain-a")
    second = sink.finish_chain("chain-a")
    assert (second.event_id, second.hash) == (first.event_id, first.hash)
    assert len(sink.ledger_stored()) == 1
    with pytest.raises(EmptyChainError):
        sink.finish_chain("never-emitted")
    assert store.stored(LEDGER_CHAIN_ID) == sink.ledger_stored()


def test_finish_open_chains(store: ChainStore) -> None:
    sink = _sink(store)
    sink.emit(_draft("chain-a"))
    sink.emit(_draft("chain-b"))
    sink.finish_chain("chain-a")
    entries = sink.finish_open_chains()
    assert len(entries) == 1
    assert entries[0].body["chain_id"] == "chain-b"
    ledger = sink.ledger_stored()
    assert len(ledger) == 2
    assert verify_stored_chain(ledger)
    assert entries[0].prev_hash is not None
    assert sink.finish_open_chains() == ()


def test_failing_seal_stores_nothing(store: ChainStore) -> None:
    def seal(seq: int, prev_hash: str | None) -> AuditEvent:
        raise RuntimeError("seal failed")

    with pytest.raises(RuntimeError, match="seal failed"):
        store.append("chain-a", seal)
    assert store.stored("chain-a") == ()
    assert store.head("chain-a") is None
    assert store.chain_ids() == ()


def test_misplaced_seal_is_refused(store: ChainStore) -> None:
    def seal(seq: int, prev_hash: str | None) -> AuditEvent:
        return seal_event(_draft("chain-b"), seq=seq, prev_hash=prev_hash)

    with pytest.raises(AuditError):
        store.append("chain-a", seal)
    assert store.stored("chain-a") == ()
    assert store.stored("chain-b") == ()


def test_schema_statements_are_idempotent_and_text_typed() -> None:
    assert all(s.startswith("CREATE TABLE IF NOT EXISTS ") for s in SCHEMA_STATEMENTS)
    events_ddl = next(s for s in SCHEMA_STATEMENTS if "audit_events" in s)
    assert "stored TEXT NOT NULL" in events_ddl
    assert not any(re.search(r"\bjsonb?\b", s, re.IGNORECASE) for s in SCHEMA_STATEMENTS)


def test_eight_threads_on_one_sqlite_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.db"
    SqliteChainStore(path).ensure_schema()
    errors: list[BaseException] = []

    def work() -> None:
        try:
            sink = _sink(SqliteChainStore(path))
            for _ in range(10):
                sink.emit(_draft("shared"))
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=work) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    stored = SqliteChainStore(path).stored("shared")
    assert len(stored) == 80
    assert verify_stored_chain(stored)
    assert [AuditEvent.model_validate_json(s).seq for s in stored] == list(range(80))
