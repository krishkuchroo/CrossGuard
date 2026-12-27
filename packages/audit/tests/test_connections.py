"""Kept Postgres connections: used again, replaced when broken, and nothing sent twice.

The unit tests ask no server. The last ones run when CROSSGUARD_TEST_POSTGRES_DSN is set.
"""

from __future__ import annotations

import os
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import cast
from uuid import uuid4

import psycopg
import pytest
from psycopg.rows import TupleRow

from crossguard_audit import LedgerAuditSink, PostgresChainStore, StoreUnavailableError
from crossguard_audit.connections import KEEP, Connect, KeptConnections
from crossguard_contracts import AuditEventDraft, Surface, verify_stored_chain


class Fake:
    """A connection that notes what it is sent. ``broken`` makes the next statement fail."""

    def __init__(self) -> None:
        self.sent: list[str] = []
        self.broken = False
        self.closed = False

    def execute(self, statement: str) -> None:
        assert not self.closed
        if self.broken:
            raise psycopg.OperationalError("server closed the connection")
        self.sent.append(statement)

    @contextmanager
    def transaction(self) -> Generator[None]:
        self.execute("BEGIN")
        try:
            yield
        except BaseException:
            self.sent.append("ROLLBACK")
            raise
        self.execute("COMMIT")

    def close(self) -> None:
        self.closed = True


class Server:
    def __init__(self) -> None:
        self.made: list[Fake] = []
        self.down = False

    def connect(self) -> psycopg.Connection[TupleRow]:
        if self.down:
            raise psycopg.OperationalError("connection refused")
        self.made.append(Fake())
        return cast("psycopg.Connection[TupleRow]", self.made[-1])


def write(kept: KeptConnections, text: str) -> None:
    conn = kept.take()
    with kept.transaction(conn):
        cast("Fake", conn).execute(text)


def test_a_connection_is_used_again() -> None:
    server = Server()
    kept = KeptConnections(server.connect)
    for text in ("one", "two"):
        write(kept, text)
    (conn,) = server.made
    assert conn.sent == ["BEGIN", "one", "COMMIT", "SELECT 1", "BEGIN", "two", "COMMIT"]


def test_one_that_broke_while_idle_is_replaced_before_anything_is_sent() -> None:
    server = Server()
    kept = KeptConnections(server.connect)
    write(kept, "one")
    server.made[0].broken = True
    write(kept, "two")
    first, second = server.made
    assert first.closed
    assert "two" not in first.sent
    assert second.sent == ["BEGIN", "two", "COMMIT"]


def test_a_server_that_is_gone_is_said_to_be_gone() -> None:
    server = Server()
    store = PostgresChainStore(connect=server.connect)
    store.ensure_schema()
    server.made[0].broken = server.down = True
    with pytest.raises(StoreUnavailableError):
        store.ensure_schema()


@pytest.mark.parametrize("ends", ["the caller fails", "the commit fails", "interrupted"])
def test_a_transaction_that_fails_is_not_repeated_and_its_connection_is_not_kept(
    ends: str,
) -> None:
    server = Server()
    kept = KeptConnections(server.connect)
    expected: type[BaseException] = {
        "the caller fails": LookupError,
        "the commit fails": psycopg.OperationalError,
        "interrupted": KeyboardInterrupt,
    }[ends]
    conn = kept.take()
    with pytest.raises(expected), kept.transaction(conn):
        cast("Fake", conn).execute("one")
        if ends == "the commit fails":
            cast("Fake", conn).broken = True
        else:
            raise expected
    assert server.made[0].closed
    assert server.made[0].sent.count("one") == 1
    write(kept, "two")
    assert [made.sent.count("one") for made in server.made] == [1, 0]


def test_a_burst_leaves_only_a_few_connections_open() -> None:
    server = Server()
    kept = KeptConnections(server.connect)
    taken = [kept.take() for _ in range(KEEP + 3)]
    assert len(server.made) == KEEP + 3  # one for each user, never shared
    for conn in taken:
        with kept.transaction(conn):
            pass
    assert sum(not made.closed for made in server.made) == KEEP


# ------------------------------------------------------------------ with a real server

needs_server = pytest.mark.skipif(
    not os.environ.get("CROSSGUARD_TEST_POSTGRES_DSN"),
    reason="set CROSSGUARD_TEST_POSTGRES_DSN to run the Postgres store tests",
)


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


@pytest.mark.integration
@needs_server
def test_a_restart_of_the_server_between_two_events_loses_and_doubles_nothing(
    postgres_connect: Connect,
) -> None:
    opened: list[psycopg.Connection[TupleRow]] = []

    def connect() -> psycopg.Connection[TupleRow]:
        opened.append(postgres_connect())
        return opened[-1]

    store = PostgresChainStore(connect=connect)
    store.ensure_schema()
    sink = LedgerAuditSink(store)
    for _ in range(3):
        sink.emit(_draft("chain-a"))
    assert len(opened) == 1
    with postgres_connect() as admin:
        admin.execute("SELECT pg_terminate_backend(%s)", (opened[0].info.backend_pid,))
    for _ in range(3):
        sink.emit(_draft("chain-a"))
    assert len(opened) == 2
    stored = store.stored("chain-a")
    assert len(stored) == 6
    assert verify_stored_chain(stored)


@pytest.mark.integration
@needs_server
def test_a_connection_that_breaks_in_a_transaction_writes_nothing(
    postgres_connect: Connect,
) -> None:
    kept = KeptConnections(postgres_connect)
    conn = kept.take()
    with kept.transaction(conn):
        conn.execute("CREATE TABLE notes (text TEXT)")
    conn = kept.take()
    with pytest.raises(psycopg.OperationalError), kept.transaction(conn):
        conn.execute("INSERT INTO notes VALUES ('one')")
        with postgres_connect() as admin:
            admin.execute("SELECT pg_terminate_backend(%s)", (conn.info.backend_pid,))
    conn = kept.take()
    with kept.transaction(conn):
        assert conn.execute("SELECT count(*) FROM notes").fetchone() == (0,)
    conn.close()
