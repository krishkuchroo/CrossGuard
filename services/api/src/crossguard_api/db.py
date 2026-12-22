"""A small two-dialect database helper for the service state store.

SQL is written once with ``?`` markers: SQLite takes it as written and Postgres gets ``%s``.
Every statement is a literal constant and values travel only as bound parameters; no SQL text
contains ``%``. Each ``transaction()`` opens its own connection, so a transaction is the unit of
atomicity.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Generator, Sequence
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from typing import Final, LiteralString, Protocol

import psycopg
from psycopg.rows import TupleRow

Param = str | int | None
Row = tuple[object, ...]


LOCK_SCHEMA: Final[LiteralString] = "SELECT pg_advisory_xact_lock(7305421968)"
"""Two sessions that run ``CREATE TABLE IF NOT EXISTS`` at once can fail on a catalogue index.
The audit store takes the same lock with a statement of its own; a test compares the two. The key
is any fixed number. Never run against a server."""


class StateUnavailableError(Exception):
    """The state database cannot be reached. The message never holds connection settings."""


class StateConflictError(Exception):
    """A write violated a uniqueness rule of the state store."""


class Tx(Protocol):
    def execute(self, sql: LiteralString, params: Sequence[Param] = ()) -> int:
        """Run one statement; the row count it changed."""
        ...

    def fetchone(self, sql: LiteralString, params: Sequence[Param] = ()) -> Row | None: ...

    def fetchall(self, sql: LiteralString, params: Sequence[Param] = ()) -> list[Row]: ...

    def lock_schema(self) -> None:
        """Wait until no other process is creating tables. The lock ends with the transaction."""
        ...


class Database(Protocol):
    def transaction(self) -> AbstractContextManager[Tx]:
        """Commit on a normal exit, roll back on an exception."""
        ...


class _SqliteTx:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def execute(self, sql: LiteralString, params: Sequence[Param] = ()) -> int:
        try:
            return self._conn.execute(sql, tuple(params)).rowcount
        except sqlite3.IntegrityError:
            raise StateConflictError("the write conflicts with an existing row") from None

    def fetchone(self, sql: LiteralString, params: Sequence[Param] = ()) -> Row | None:
        row: Row | None = self._conn.execute(sql, tuple(params)).fetchone()
        return row

    def fetchall(self, sql: LiteralString, params: Sequence[Param] = ()) -> list[Row]:
        rows: list[Row] = self._conn.execute(sql, tuple(params)).fetchall()
        return rows

    def lock_schema(self) -> None:
        """Nothing to do: ``BEGIN IMMEDIATE`` already lets one writer in at a time."""


class SqliteDatabase:
    """SQLite file; one connection per transaction, WAL, ``BEGIN IMMEDIATE``."""

    def __init__(self, path: Path | str) -> None:
        self._path = str(path)

    def __repr__(self) -> str:
        return f"SqliteDatabase({self._path!r})"

    @contextmanager
    def transaction(self) -> Generator[Tx]:
        conn = sqlite3.connect(self._path, timeout=30, isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield _SqliteTx(conn)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()


Connect = Callable[[], psycopg.Connection[TupleRow]]


def _pg(sql: LiteralString) -> LiteralString:
    return sql.replace("?", "%s")


class _PostgresTx:
    def __init__(self, conn: psycopg.Connection[TupleRow]) -> None:
        self._conn = conn

    def execute(self, sql: LiteralString, params: Sequence[Param] = ()) -> int:
        try:
            return self._conn.execute(_pg(sql), tuple(params)).rowcount
        except psycopg.errors.IntegrityError:
            raise StateConflictError("the write conflicts with an existing row") from None

    def fetchone(self, sql: LiteralString, params: Sequence[Param] = ()) -> Row | None:
        row: Row | None = self._conn.execute(_pg(sql), tuple(params)).fetchone()
        return row

    def fetchall(self, sql: LiteralString, params: Sequence[Param] = ()) -> list[Row]:
        rows: list[Row] = self._conn.execute(_pg(sql), tuple(params)).fetchall()
        return rows

    def lock_schema(self) -> None:
        self._conn.execute(LOCK_SCHEMA)


class PostgresDatabase:
    """Postgres through psycopg 3. Construction never opens a connection."""

    def __init__(self, dsn: str | None = None, *, connect: Connect | None = None) -> None:
        if (dsn is None) == (connect is None):
            raise ValueError("give exactly one of the parameters dsn and connect")
        if connect is not None:
            self._connect: Connect = connect
        else:
            given = dsn or ""

            def _from_dsn() -> psycopg.Connection[TupleRow]:
                return psycopg.connect(given)

            self._connect = _from_dsn

    def __repr__(self) -> str:
        return "PostgresDatabase(<connection settings hidden>)"

    @contextmanager
    def transaction(self) -> Generator[Tx]:
        try:
            conn = self._connect()
        except psycopg.OperationalError:
            raise StateUnavailableError("cannot connect to the Postgres state store") from None
        with conn:
            yield _PostgresTx(conn)
