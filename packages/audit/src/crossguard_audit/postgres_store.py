"""Postgres chain store: psycopg 3, for the service (phase 2).

The same two tables as the SQLite store, with the stored event as TEXT. Each public method
opens its own connection from an injectable ``connect`` callable and runs in one
transaction (``with conn:`` commits on success, rolls back on an exception, then closes);
there is no pooling yet. Appends to one chain are serialised by ``INSERT ... ON CONFLICT DO
NOTHING`` followed by ``SELECT ... FOR UPDATE`` on the chain's row, and the primary key
``(chain_id, seq)`` is the backstop. ``finish`` always locks the run chain first and the
ledger chain second, so two finishes cannot deadlock. The contract is on ``ChainStore``.

The DSN is held only inside the default connect closure. It is not in ``repr``, and a
failed connection is raised as ``StoreUnavailableError`` without the driver's message,
which can carry a host or user name.
"""

from __future__ import annotations

from collections.abc import Callable

import psycopg
from psycopg.rows import TupleRow

from crossguard_contracts import AuditEvent

from ._sql import (
    ADVANCE_CHAIN,
    INSERT_CHAIN,
    INSERT_EVENT,
    LOCK_SCHEMA,
    MARK_FINISHED,
    SCHEMA_STATEMENTS,
    SELECT_CHAIN,
    SELECT_CHAIN_FOR_UPDATE,
    SELECT_CHAIN_IDS,
    SELECT_EVENT_AT,
    SELECT_STORED,
)
from .errors import (
    AuditError,
    ChainFinishedError,
    EmptyChainError,
    ReservedChainError,
    StoreUnavailableError,
)
from .store import LEDGER_CHAIN_ID, ChainHead, LedgerSeal, Seal, check_sealed

Connect = Callable[[], psycopg.Connection[TupleRow]]
"""Opens a new connection. The store closes it after one operation."""

_ChainRow = tuple[int, str | None, str | None, bool, int | None]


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


class PostgresChainStore:
    """A ``ChainStore`` over Postgres. Construction never opens a connection."""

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
        return "PostgresChainStore(<connection settings hidden>)"

    def _open(self) -> psycopg.Connection[TupleRow]:
        try:
            return self._connect()
        except psycopg.OperationalError:
            raise StoreUnavailableError("cannot connect to the Postgres audit store") from None

    @staticmethod
    def _chain_row_for_update(
        conn: psycopg.Connection[TupleRow], chain_id: str
    ) -> _ChainRow | None:
        row: _ChainRow | None = conn.execute(SELECT_CHAIN_FOR_UPDATE, (chain_id,)).fetchone()
        return row

    def ensure_schema(self) -> None:
        with self._open() as conn:
            conn.execute(LOCK_SCHEMA)
            for statement in SCHEMA_STATEMENTS:
                conn.execute(statement)

    def append(self, chain_id: str, seal: Seal) -> AuditEvent:
        if chain_id == LEDGER_CHAIN_ID:
            raise ReservedChainError(f"chain {LEDGER_CHAIN_ID!r} is written only by finish")
        with self._open() as conn:
            conn.execute(INSERT_CHAIN, (chain_id,))
            row = self._chain_row_for_update(conn, chain_id)
            if row is None:
                raise AuditError(f"chain {chain_id!r} has no state row after insert")
            next_seq, head_hash, _head_event_id, finished, _ledger_seq = row
            if finished:
                raise ChainFinishedError(f"chain {chain_id!r} is finished")
            event = seal(next_seq, head_hash)
            check_sealed(event, chain_id=chain_id, seq=next_seq, prev_hash=head_hash)
            conn.execute(
                INSERT_EVENT,
                (chain_id, next_seq, str(event.event_id), event.hash, event.to_stored_json()),
            )
            conn.execute(ADVANCE_CHAIN, (next_seq + 1, event.hash, str(event.event_id), chain_id))
        return event

    def finish(self, chain_id: str, seal_ledger_entry: LedgerSeal) -> AuditEvent:
        if chain_id == LEDGER_CHAIN_ID:
            raise ReservedChainError(f"chain {LEDGER_CHAIN_ID!r} cannot be finished")
        with self._open() as conn:
            # Lock order is fixed: the run chain first, the ledger chain second.
            row = self._chain_row_for_update(conn, chain_id)
            head = None if row is None else _head_of(chain_id, row)
            if row is None or head is None:
                raise EmptyChainError(f"chain {chain_id!r} is unknown or has no events")
            if head.finished:
                return self._existing_entry(conn, chain_id, row[4])
            head_row: tuple[str] | None = conn.execute(
                SELECT_EVENT_AT, (chain_id, head.seq)
            ).fetchone()
            if head_row is None:
                raise AuditError(
                    f"chain {chain_id!r} has a head but no stored event at seq {head.seq}"
                )
            conn.execute(INSERT_CHAIN, (LEDGER_CHAIN_ID,))
            ledger_row = self._chain_row_for_update(conn, LEDGER_CHAIN_ID)
            if ledger_row is None:
                raise AuditError("ledger chain has no state row after insert")
            ledger_seq, ledger_prev_hash = ledger_row[0], ledger_row[1]
            entry = seal_ledger_entry(head, head_row[0], ledger_seq, ledger_prev_hash)
            check_sealed(
                entry, chain_id=LEDGER_CHAIN_ID, seq=ledger_seq, prev_hash=ledger_prev_hash
            )
            conn.execute(
                INSERT_EVENT,
                (
                    LEDGER_CHAIN_ID,
                    ledger_seq,
                    str(entry.event_id),
                    entry.hash,
                    entry.to_stored_json(),
                ),
            )
            conn.execute(
                ADVANCE_CHAIN, (ledger_seq + 1, entry.hash, str(entry.event_id), LEDGER_CHAIN_ID)
            )
            conn.execute(MARK_FINISHED, (ledger_seq, chain_id))
        return entry

    @staticmethod
    def _existing_entry(
        conn: psycopg.Connection[TupleRow], chain_id: str, ledger_seq: int | None
    ) -> AuditEvent:
        if ledger_seq is None:
            raise AuditError(f"chain {chain_id!r} is finished but has no ledger seq")
        found: tuple[str] | None = conn.execute(
            SELECT_EVENT_AT, (LEDGER_CHAIN_ID, ledger_seq)
        ).fetchone()
        if found is None:
            raise AuditError(f"ledger entry {ledger_seq} for chain {chain_id!r} is missing")
        return AuditEvent.model_validate_json(found[0])

    def chain_ids(self) -> tuple[str, ...]:
        with self._open() as conn:
            rows: list[tuple[str]] = conn.execute(SELECT_CHAIN_IDS).fetchall()
        return tuple(sorted(r[0] for r in rows))

    def stored(self, chain_id: str) -> tuple[str, ...]:
        with self._open() as conn:
            rows: list[tuple[str]] = conn.execute(SELECT_STORED, (chain_id,)).fetchall()
        return tuple(r[0] for r in rows)

    def head(self, chain_id: str) -> ChainHead | None:
        with self._open() as conn:
            row: _ChainRow | None = conn.execute(SELECT_CHAIN, (chain_id,)).fetchone()
        return None if row is None else _head_of(chain_id, row)
