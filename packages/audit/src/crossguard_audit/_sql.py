"""SQL text shared by the SQLite store and the Postgres store.

Every statement is a literal constant. Parameter markers are ``%s`` (psycopg's style); the
SQLite store swaps them for ``?``. Table names are written out and no runtime value is ever
formatted into SQL: values travel only as bound parameters.

``audit_events.stored`` is TEXT, never a JSON column type: a JSON type would normalise the
text that verification must read exactly as it was written.
"""

from __future__ import annotations

from typing import Final, LiteralString

SCHEMA_STATEMENTS: Final[tuple[LiteralString, ...]] = (
    "CREATE TABLE IF NOT EXISTS audit_events ("
    "chain_id TEXT NOT NULL, "
    "seq INTEGER NOT NULL, "
    "event_id TEXT NOT NULL UNIQUE, "
    "hash TEXT NOT NULL, "
    "stored TEXT NOT NULL, "
    "PRIMARY KEY (chain_id, seq))",
    "CREATE TABLE IF NOT EXISTS audit_chains ("
    "chain_id TEXT PRIMARY KEY, "
    "next_seq INTEGER NOT NULL, "
    "head_hash TEXT, "
    "head_event_id TEXT, "
    "finished BOOLEAN NOT NULL DEFAULT FALSE, "
    "ledger_seq INTEGER)",
)

LOCK_SCHEMA: Final[LiteralString] = "SELECT pg_advisory_xact_lock(7305421968)"
"""Postgres only: one process creates tables at a time; the lock ends with the transaction. The
service's state and content stores use the same key (``crossguard_api.db``)."""

INSERT_CHAIN: Final[LiteralString] = (
    "INSERT INTO audit_chains (chain_id, next_seq) VALUES (%s, 0) ON CONFLICT (chain_id) DO NOTHING"
)

SELECT_CHAIN: Final[LiteralString] = (
    "SELECT next_seq, head_hash, head_event_id, finished, ledger_seq "
    "FROM audit_chains WHERE chain_id = %s"
)

SELECT_CHAIN_FOR_UPDATE: Final[LiteralString] = SELECT_CHAIN + " FOR UPDATE"
"""Postgres only: lock the chain's row. SQLite has no row locks and uses BEGIN IMMEDIATE."""

INSERT_EVENT: Final[LiteralString] = (
    "INSERT INTO audit_events (chain_id, seq, event_id, hash, stored) VALUES (%s, %s, %s, %s, %s)"
)

ADVANCE_CHAIN: Final[LiteralString] = (
    "UPDATE audit_chains SET next_seq = %s, head_hash = %s, head_event_id = %s WHERE chain_id = %s"
)

MARK_FINISHED: Final[LiteralString] = (
    "UPDATE audit_chains SET finished = TRUE, ledger_seq = %s WHERE chain_id = %s"
)

SELECT_EVENT_AT: Final[LiteralString] = (
    "SELECT stored FROM audit_events WHERE chain_id = %s AND seq = %s"
)

SELECT_STORED: Final[LiteralString] = (
    "SELECT stored FROM audit_events WHERE chain_id = %s ORDER BY seq"
)

SELECT_CHAIN_IDS: Final[LiteralString] = (
    "SELECT DISTINCT chain_id FROM audit_events ORDER BY chain_id"
)
