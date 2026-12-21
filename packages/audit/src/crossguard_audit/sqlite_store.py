"""SQLite chain store: stdlib ``sqlite3``, for the one-shot driver, the harness and tests.

Each public method opens its own connection and closes it in ``finally``. Writes run in
``BEGIN IMMEDIATE`` so one writer at a time holds the database; ``timeout=30`` makes a
second writer wait rather than fail, and the primary key ``(chain_id, seq)`` is the
backstop against a fork. The run chain is read before the ledger chain in ``finish`` so
the order matches the Postgres store. The contract is documented on ``ChainStore``.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import LiteralString

from crossguard_contracts import AuditEvent

from ._sql import (
    ADVANCE_CHAIN,
    INSERT_CHAIN,
    INSERT_EVENT,
    MARK_FINISHED,
    SCHEMA_STATEMENTS,
    SELECT_CHAIN,
    SELECT_CHAIN_IDS,
    SELECT_EVENT_AT,
    SELECT_STORED,
)
from .errors import AuditError, ChainFinishedError, EmptyChainError, ReservedChainError
from .store import LEDGER_CHAIN_ID, ChainHead, LedgerSeal, Seal, check_sealed

_ChainRow = tuple[int, str | None, str | None, int, int | None]


def _q(sql: LiteralString) -> str:
    """Swap psycopg-style ``%s`` markers for SQLite's ``?``."""
    return sql.replace("%s", "?")


def _head_of(chain_id: str, row: _ChainRow) -> ChainHead | None:
    next_seq, head_hash, head_event_id, finished, _ledger_seq = row
    if next_seq == 0 or head_hash is None or head_event_id is None:
        return None
    return ChainHead(
        chain_id=chain_id,
        seq=next_seq - 1,
        hash=head_hash,
        event_id=head_event_id,
        finished=bool(finished),
    )


class SqliteChainStore:
    """A ``ChainStore`` over one SQLite file. Construction never touches the file."""

    def __init__(self, path: Path | str) -> None:
        self._path = str(path)

    def __repr__(self) -> str:
        return f"SqliteChainStore({self._path!r})"

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, timeout=30, isolation_level=None)

    def _chain_row(self, conn: sqlite3.Connection, chain_id: str) -> _ChainRow | None:
        row: _ChainRow | None = conn.execute(_q(SELECT_CHAIN), (chain_id,)).fetchone()
        return row

    def ensure_schema(self) -> None:
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            for statement in SCHEMA_STATEMENTS:
                conn.execute(statement)
        finally:
            conn.close()

    def append(self, chain_id: str, seal: Seal) -> AuditEvent:
        if chain_id == LEDGER_CHAIN_ID:
            raise ReservedChainError(f"chain {LEDGER_CHAIN_ID!r} is written only by finish")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(_q(INSERT_CHAIN), (chain_id,))
                row = self._chain_row(conn, chain_id)
                if row is None:
                    raise AuditError(f"chain {chain_id!r} has no state row after insert")
                next_seq, head_hash, _head_event_id, finished, _ledger_seq = row
                if finished:
                    raise ChainFinishedError(f"chain {chain_id!r} is finished")
                event = seal(next_seq, head_hash)
                check_sealed(event, chain_id=chain_id, seq=next_seq, prev_hash=head_hash)
                conn.execute(
                    _q(INSERT_EVENT),
                    (chain_id, next_seq, str(event.event_id), event.hash, event.to_stored_json()),
                )
                conn.execute(
                    _q(ADVANCE_CHAIN),
                    (next_seq + 1, event.hash, str(event.event_id), chain_id),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()
        return event

    def finish(self, chain_id: str, seal_ledger_entry: LedgerSeal) -> AuditEvent:
        if chain_id == LEDGER_CHAIN_ID:
            raise ReservedChainError(f"chain {LEDGER_CHAIN_ID!r} cannot be finished")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                entry = self._finish_locked(conn, chain_id, seal_ledger_entry)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()
        return entry

    def _finish_locked(
        self, conn: sqlite3.Connection, chain_id: str, seal_ledger_entry: LedgerSeal
    ) -> AuditEvent:
        row = self._chain_row(conn, chain_id)
        head = None if row is None else _head_of(chain_id, row)
        if row is None or head is None:
            raise EmptyChainError(f"chain {chain_id!r} is unknown or has no events")
        if head.finished:
            return self._existing_entry(conn, chain_id, row[4])
        head_row: tuple[str] | None = conn.execute(
            _q(SELECT_EVENT_AT), (chain_id, head.seq)
        ).fetchone()
        if head_row is None:
            raise AuditError(f"chain {chain_id!r} has a head but no stored event at seq {head.seq}")
        conn.execute(_q(INSERT_CHAIN), (LEDGER_CHAIN_ID,))
        ledger_row = self._chain_row(conn, LEDGER_CHAIN_ID)
        if ledger_row is None:
            raise AuditError("ledger chain has no state row after insert")
        ledger_seq, ledger_prev_hash = ledger_row[0], ledger_row[1]
        entry = seal_ledger_entry(head, head_row[0], ledger_seq, ledger_prev_hash)
        check_sealed(entry, chain_id=LEDGER_CHAIN_ID, seq=ledger_seq, prev_hash=ledger_prev_hash)
        conn.execute(
            _q(INSERT_EVENT),
            (LEDGER_CHAIN_ID, ledger_seq, str(entry.event_id), entry.hash, entry.to_stored_json()),
        )
        conn.execute(
            _q(ADVANCE_CHAIN),
            (ledger_seq + 1, entry.hash, str(entry.event_id), LEDGER_CHAIN_ID),
        )
        conn.execute(_q(MARK_FINISHED), (ledger_seq, chain_id))
        return entry

    def _existing_entry(
        self, conn: sqlite3.Connection, chain_id: str, ledger_seq: int | None
    ) -> AuditEvent:
        if ledger_seq is None:
            raise AuditError(f"chain {chain_id!r} is finished but has no ledger seq")
        found: tuple[str] | None = conn.execute(
            _q(SELECT_EVENT_AT), (LEDGER_CHAIN_ID, ledger_seq)
        ).fetchone()
        if found is None:
            raise AuditError(f"ledger entry {ledger_seq} for chain {chain_id!r} is missing")
        return AuditEvent.model_validate_json(found[0])

    def chain_ids(self) -> tuple[str, ...]:
        conn = self._connect()
        try:
            rows: list[tuple[str]] = conn.execute(SELECT_CHAIN_IDS).fetchall()
        finally:
            conn.close()
        return tuple(r[0] for r in rows)

    def stored(self, chain_id: str) -> tuple[str, ...]:
        conn = self._connect()
        try:
            rows: list[tuple[str]] = conn.execute(_q(SELECT_STORED), (chain_id,)).fetchall()
        finally:
            conn.close()
        return tuple(r[0] for r in rows)

    def head(self, chain_id: str) -> ChainHead | None:
        conn = self._connect()
        try:
            row = self._chain_row(conn, chain_id)
        finally:
            conn.close()
        return None if row is None else _head_of(chain_id, row)
