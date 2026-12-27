"""Processes that start together create the tables one after the other.

The unit tests note the statements and ask no server. The last test needs a Postgres server
(``CROSSGUARD_TEST_POSTGRES_DSN``) and has never run.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from collections.abc import Callable, Generator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import cast
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from psycopg.rows import TupleRow

from crossguard_api.db import PostgresDatabase, SqliteDatabase
from crossguard_api.state import SqlStateStore
from crossguard_audit import PostgresChainStore
from crossguard_worker.refs import SqlContentStore

Connect = Callable[[], psycopg.Connection[TupleRow]]
DSN_ENV = "CROSSGUARD_TEST_POSTGRES_DSN"


def ensure_all(connect: Connect) -> list[Callable[[], None]]:
    db = PostgresDatabase(connect=connect)
    return [
        SqlStateStore(db).ensure_schema,
        SqlContentStore(db).ensure_schema,
        PostgresChainStore(connect=connect).ensure_schema,
    ]


class RecordingConnection:
    def __init__(self) -> None:
        self.statements: list[str] = []

    @contextmanager
    def transaction(self) -> Generator[None]:
        yield

    def execute(self, statement: str, params: tuple[object, ...] = ()) -> SimpleNamespace:
        self.statements.append(statement)
        return SimpleNamespace(rowcount=0)


def test_all_three_stores_take_one_lock_before_the_first_table() -> None:
    opened: list[RecordingConnection] = []

    def connect() -> psycopg.Connection[TupleRow]:
        opened.append(RecordingConnection())
        return cast("psycopg.Connection[TupleRow]", opened[-1])

    for ensure in ensure_all(connect):
        ensure()
    # the first two stores share one database, and so one connection
    state_and_content, audit = opened
    split = state_and_content.statements.index("SELECT 1")
    transactions = (
        state_and_content.statements[:split],
        state_and_content.statements[split + 1 :],
        audit.statements,
    )
    for statements in transactions:
        assert statements[0].startswith("SELECT pg_advisory_xact_lock(")
        assert statements[1].startswith("CREATE TABLE")
        assert sum("advisory" in statement for statement in statements) == 1
    assert len({statements[0] for statements in transactions}) == 1


def test_sqlite_gets_no_such_statement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []
    real = sqlite3.connect

    def connect(path: str, **options: object) -> sqlite3.Connection:
        conn = real(path, timeout=30, isolation_level=None)
        conn.set_trace_callback(seen.append)
        return conn

    monkeypatch.setattr("crossguard_api.db.sqlite3.connect", connect)
    db = SqliteDatabase(tmp_path / "state.db")
    for _ in range(2):
        SqlStateStore(db).ensure_schema()
        SqlContentStore(db).ensure_schema()
    assert any(statement.startswith("CREATE TABLE") for statement in seen)
    assert not any("advisory" in statement for statement in seen)
    assert SqlStateStore(db).record_delivery("one") is True


@pytest.mark.integration
@pytest.mark.skipif(not os.environ.get(DSN_ENV), reason=f"set {DSN_ENV} to run this test")
def test_eight_threads_create_the_tables_on_an_empty_schema() -> None:
    dsn = os.environ[DSN_ENV]
    name = "crossguard_test_" + uuid4().hex

    def connect() -> psycopg.Connection[TupleRow]:
        return psycopg.connect(dsn, options=f"-c search_path={name}")

    errors: list[BaseException] = []
    together = threading.Barrier(8)

    def work() -> None:
        try:
            together.wait(timeout=30)
            for ensure in ensure_all(connect):
                ensure()
        except BaseException as exc:
            errors.append(exc)

    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(name)))
        try:
            threads = [threading.Thread(target=work) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        finally:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(name)))
    assert errors == []
