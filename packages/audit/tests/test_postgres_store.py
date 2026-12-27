"""PostgresChainStore: DSN hiding (unit) and concurrent appends on a real server (integration).

The unit tests open no connection. The integration test runs only when
CROSSGUARD_TEST_POSTGRES_DSN is set; see conftest.py.
"""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import cast
from uuid import uuid4

import psycopg
import pytest
from psycopg.rows import TupleRow

from crossguard_audit import (
    AuditError,
    LedgerAuditSink,
    PostgresChainStore,
    StoreUnavailableError,
)
from crossguard_audit.connections import Connect
from crossguard_contracts import AuditEventDraft, Surface, verify_stored_chain

FAKE_SECRET = "fake-" + "p" * 10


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
        body={"stage": "scan", "status": "completed"},
        chain_id=chain_id,
    )


def test_the_dsn_is_hidden() -> None:
    store = PostgresChainStore("postgresql://audit:" + FAKE_SECRET + "@localhost/audit")
    assert "fake-" not in repr(store)
    assert "fake-" not in str(store)
    assert repr(store) == "PostgresChainStore(<connection settings hidden>)"


def test_exactly_one_of_dsn_and_connect() -> None:
    def never() -> psycopg.Connection[TupleRow]:
        raise AssertionError("must not connect")

    with pytest.raises(ValueError, match="dsn"):
        PostgresChainStore()
    with pytest.raises(ValueError, match="connect"):
        PostgresChainStore("x", connect=never)


def test_connection_failure_hides_the_driver_message() -> None:
    def refuse() -> psycopg.Connection[TupleRow]:
        raise psycopg.OperationalError("password authentication failed " + FAKE_SECRET)

    store = PostgresChainStore(connect=refuse)
    with pytest.raises(StoreUnavailableError) as raised:
        store.ensure_schema()
    assert FAKE_SECRET not in str(raised.value)
    assert isinstance(raised.value, AuditError)
    assert raised.value.__cause__ is None
    assert raised.value.__suppress_context__ is True


class RecordingConnection:
    """Notes every statement; stands in for a connection, no server is asked."""

    def __init__(self) -> None:
        self.statements: list[str] = []

    @contextmanager
    def transaction(self) -> Generator[None]:
        yield
        self.statements.append("END")

    def execute(self, statement: str) -> None:
        self.statements.append(statement)


def test_the_tables_are_created_under_a_lock() -> None:
    made = RecordingConnection()
    store = PostgresChainStore(connect=lambda: cast("psycopg.Connection[TupleRow]", made))
    store.ensure_schema()
    lock, *tables, end = made.statements
    assert lock.startswith("SELECT pg_advisory_xact_lock(")
    assert len(tables) == 2
    assert all(table.startswith("CREATE TABLE") for table in tables)
    assert end == "END"


@pytest.mark.integration
@pytest.mark.skipif(
    not os.environ.get("CROSSGUARD_TEST_POSTGRES_DSN"),
    reason="set CROSSGUARD_TEST_POSTGRES_DSN to run the Postgres store tests",
)
def test_eight_threads_on_one_postgres_chain(postgres_connect: Connect) -> None:
    sinks = [LedgerAuditSink(PostgresChainStore(connect=postgres_connect)) for _ in range(8)]
    errors: list[BaseException] = []

    def work(sink: LedgerAuditSink) -> None:
        try:
            for _ in range(10):
                sink.emit(_draft("chain-a"))
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(sink,)) for sink in sinks]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    stored = sinks[0].stored("chain-a")
    assert len(stored) == 80
    assert verify_stored_chain(stored)
    assert [json.loads(t)["seq"] for t in stored] == list(range(80))
