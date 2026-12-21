"""Sink behaviour: parity with InMemoryAuditSink, port conformance, redaction before hashing."""

from __future__ import annotations

import itertools
import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import JsonValue

from crossguard_audit import AuditError, LedgerAuditSink, MemoryChainStore, SqliteChainStore
from crossguard_contracts import AuditEvent, AuditEventDraft, Surface, verify_stored_chain
from crossguard_pipeline import AuditSinkPort, InMemoryAuditSink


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


def test_sink_satisfies_the_pipeline_port() -> None:
    port: AuditSinkPort = LedgerAuditSink(MemoryChainStore())
    event = port.emit(_draft("chain-a"))
    assert event.seq == 0


def test_parity_with_the_in_memory_sink() -> None:
    reference = InMemoryAuditSink()
    ledger = LedgerAuditSink(MemoryChainStore())
    chains = ["chain-a", "chain-b", "chain-c"]
    order = [chains[i % 3] for i in range(12)]
    drafts = [_draft(c) for c in order]
    ref_events = [reference.emit(d) for d in drafts]
    led_events = [ledger.emit(d) for d in drafts]

    def by_chain(events: list[AuditEvent], chain_id: str) -> list[AuditEvent]:
        return [e for e in events if e.chain_id == chain_id]

    for chain_id in chains:
        ref = by_chain(ref_events, chain_id)
        led = by_chain(led_events, chain_id)
        assert [e.seq for e in led] == [e.seq for e in ref] == [0, 1, 2, 3]
        for events in (ref, led):
            assert events[0].prev_hash is None
            assert all(b.prev_hash == a.hash for a, b in itertools.pairwise(events))
    assert set(ledger.chain_ids()) == set(reference.chain_ids())
    assert reference.chain_is_intact()
    assert ledger.chain_is_intact()


def test_redaction_runs_before_hashing(tmp_path: Path) -> None:
    fake_token = "ghp_" + "a" * 36
    fake_key = "sk-" + "z" * 24
    sink = LedgerAuditSink(SqliteChainStore(tmp_path / "audit.db"))
    event = sink.emit(_draft("chain-a", {"note": "token " + fake_token, "api_key": fake_key}))
    (stored,) = sink.stored("chain-a")
    assert fake_token not in stored
    assert fake_key not in stored
    assert "[REDACTED:github_token]" in stored
    assert '"[REDACTED]"' in stored
    assert verify_stored_chain([stored])
    assert json.loads(stored)["hash"] == event.hash


def test_a_redactor_that_changes_the_chain_is_refused() -> None:
    def rechain(draft: AuditEventDraft) -> AuditEventDraft:
        return draft.model_copy(update={"chain_id": "other"})

    sink = LedgerAuditSink(MemoryChainStore(), redact=rechain)
    with pytest.raises(AuditError):
        sink.emit(_draft("chain-a"))
    assert sink.stored("chain-a") == ()
    assert sink.stored("other") == ()
