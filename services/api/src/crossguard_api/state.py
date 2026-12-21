"""Durable service state: delivery de-duplication, attempt numbering and run records.

``MemoryStateStore`` lives and dies with the process. ``SqlStateStore`` keeps the same
behaviour over a ``Database`` (SQLite or Postgres) with literal, parameterised SQL.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from typing import Final, LiteralString, Protocol

from crossguard_contracts import RunRecord
from crossguard_pipeline import EntryPoint

from .db import Database, Row, StateConflictError


class AttemptStatus(StrEnum):
    COMPLETED = "completed"
    SUPERSEDED = "superseded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


@dataclass(frozen=True)
class AttemptRow:
    run_id: str
    repo: str
    pr_number: int
    head_sha: str
    attempt: int
    entry: EntryPoint
    status: AttemptStatus | None = None
    """``None`` while the attempt is in flight."""


class StateStore(Protocol):
    def record_delivery(self, delivery_id: str) -> bool:
        """``True`` only the first time ``delivery_id`` is seen; atomic."""
        ...

    def next_attempt(self, repo: str, pr_number: int, head_sha: str) -> int:
        """1 for a head SHA with no attempts, else the highest begun attempt plus one."""
        ...

    def begin_attempt(
        self,
        run_id: str,
        repo: str,
        pr_number: int,
        head_sha: str,
        attempt: int,
        entry: EntryPoint,
    ) -> None:
        """Record an in-flight attempt. Raises ``StateConflictError`` on a repeated id or number."""
        ...

    def end_attempt(self, run_id: str, status: AttemptStatus) -> bool:
        """``True`` only for the first end of an attempt that was begun."""
        ...

    def in_flight(self, repo: str, pr_number: int) -> tuple[AttemptRow, ...]:
        """Attempts of one pull request that have begun and not ended, oldest first."""
        ...

    def save_run_record(self, record: RunRecord) -> None: ...

    def run_record(self, run_id: str) -> str | None:
        """The stored JSON of the run record, or ``None``."""
        ...


class MemoryStateStore:
    """A ``StateStore`` under one lock."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._deliveries: set[str] = set()
        self._attempts: dict[str, AttemptRow] = {}
        self._records: dict[str, str] = {}

    def record_delivery(self, delivery_id: str) -> bool:
        with self._lock:
            if delivery_id in self._deliveries:
                return False
            self._deliveries.add(delivery_id)
            return True

    def next_attempt(self, repo: str, pr_number: int, head_sha: str) -> int:
        with self._lock:
            return 1 + max(
                (
                    row.attempt
                    for row in self._attempts.values()
                    if (row.repo, row.pr_number, row.head_sha) == (repo, pr_number, head_sha)
                ),
                default=0,
            )

    def begin_attempt(
        self,
        run_id: str,
        repo: str,
        pr_number: int,
        head_sha: str,
        attempt: int,
        entry: EntryPoint,
    ) -> None:
        with self._lock:
            clash = run_id in self._attempts or any(
                (row.repo, row.pr_number, row.head_sha, row.attempt)
                == (repo, pr_number, head_sha, attempt)
                for row in self._attempts.values()
            )
            if clash:
                raise StateConflictError("the write conflicts with an existing row")
            self._attempts[run_id] = AttemptRow(run_id, repo, pr_number, head_sha, attempt, entry)

    def end_attempt(self, run_id: str, status: AttemptStatus) -> bool:
        with self._lock:
            row = self._attempts.get(run_id)
            if row is None or row.status is not None:
                return False
            self._attempts[run_id] = replace(row, status=status)
            return True

    def in_flight(self, repo: str, pr_number: int) -> tuple[AttemptRow, ...]:
        with self._lock:
            return tuple(
                row
                for row in self._attempts.values()
                if row.repo == repo and row.pr_number == pr_number and row.status is None
            )

    def save_run_record(self, record: RunRecord) -> None:
        with self._lock:
            self._records[record.run_id] = record.model_dump_json()

    def run_record(self, run_id: str) -> str | None:
        with self._lock:
            return self._records.get(run_id)


_SCHEMA: Final[tuple[LiteralString, ...]] = (
    "CREATE TABLE IF NOT EXISTS deliveries ("
    "delivery_id TEXT PRIMARY KEY, "
    "received_at TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS attempts ("
    "run_id TEXT PRIMARY KEY, "
    "repo TEXT NOT NULL, "
    "pr_number INTEGER NOT NULL, "
    "head_sha TEXT NOT NULL, "
    "attempt INTEGER NOT NULL, "
    "entry TEXT NOT NULL, "
    "begun_at TEXT NOT NULL, "
    "status TEXT, "
    "UNIQUE (repo, pr_number, head_sha, attempt))",
    "CREATE TABLE IF NOT EXISTS run_records (run_id TEXT PRIMARY KEY, record TEXT NOT NULL)",
)

_INSERT_DELIVERY: Final[LiteralString] = (
    "INSERT INTO deliveries (delivery_id, received_at) VALUES (?, ?) "
    "ON CONFLICT (delivery_id) DO NOTHING"
)

_NEXT_ATTEMPT: Final[LiteralString] = (
    "SELECT COALESCE(MAX(attempt), 0) + 1 FROM attempts "
    "WHERE repo = ? AND pr_number = ? AND head_sha = ?"
)

_INSERT_ATTEMPT: Final[LiteralString] = (
    "INSERT INTO attempts (run_id, repo, pr_number, head_sha, attempt, entry, begun_at) "
    "VALUES (?, ?, ?, ?, ?, ?, ?)"
)

_END_ATTEMPT: Final[LiteralString] = (
    "UPDATE attempts SET status = ? WHERE run_id = ? AND status IS NULL"
)

_IN_FLIGHT: Final[LiteralString] = (
    "SELECT run_id, repo, pr_number, head_sha, attempt, entry FROM attempts "
    "WHERE repo = ? AND pr_number = ? AND status IS NULL ORDER BY begun_at, run_id"
)

_SAVE_RECORD: Final[LiteralString] = (
    "INSERT INTO run_records (run_id, record) VALUES (?, ?) "
    "ON CONFLICT (run_id) DO UPDATE SET record = excluded.record"
)

_SELECT_RECORD: Final[LiteralString] = "SELECT record FROM run_records WHERE run_id = ?"


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _attempt_row(row: Row) -> AttemptRow:
    run_id, repo, pr_number, head_sha, attempt, entry = row
    if not (
        isinstance(run_id, str)
        and isinstance(repo, str)
        and isinstance(pr_number, int)
        and isinstance(head_sha, str)
        and isinstance(attempt, int)
        and isinstance(entry, str)
    ):
        raise TypeError("unexpected column types in the attempts table")
    return AttemptRow(run_id, repo, pr_number, head_sha, attempt, EntryPoint(entry))


class SqlStateStore:
    """A ``StateStore`` over any ``Database``. Call ``ensure_schema`` once at startup."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def ensure_schema(self) -> None:
        with self._db.transaction() as tx:
            for statement in _SCHEMA:
                tx.execute(statement)

    def record_delivery(self, delivery_id: str) -> bool:
        with self._db.transaction() as tx:
            return tx.execute(_INSERT_DELIVERY, (delivery_id, _now())) == 1

    def next_attempt(self, repo: str, pr_number: int, head_sha: str) -> int:
        with self._db.transaction() as tx:
            row = tx.fetchone(_NEXT_ATTEMPT, (repo, pr_number, head_sha))
        if row is None or not isinstance(row[0], int):
            raise TypeError("unexpected result for the next attempt number")
        return row[0]

    def begin_attempt(
        self,
        run_id: str,
        repo: str,
        pr_number: int,
        head_sha: str,
        attempt: int,
        entry: EntryPoint,
    ) -> None:
        with self._db.transaction() as tx:
            tx.execute(
                _INSERT_ATTEMPT,
                (run_id, repo, pr_number, head_sha, attempt, str(entry), _now()),
            )

    def end_attempt(self, run_id: str, status: AttemptStatus) -> bool:
        with self._db.transaction() as tx:
            return tx.execute(_END_ATTEMPT, (str(status), run_id)) == 1

    def in_flight(self, repo: str, pr_number: int) -> tuple[AttemptRow, ...]:
        with self._db.transaction() as tx:
            rows = tx.fetchall(_IN_FLIGHT, (repo, pr_number))
        return tuple(_attempt_row(row) for row in rows)

    def save_run_record(self, record: RunRecord) -> None:
        with self._db.transaction() as tx:
            tx.execute(_SAVE_RECORD, (record.run_id, record.model_dump_json()))

    def run_record(self, run_id: str) -> str | None:
        with self._db.transaction() as tx:
            row = tx.fetchone(_SELECT_RECORD, (run_id,))
        if row is None:
            return None
        if not isinstance(row[0], str):
            raise TypeError("unexpected column type in the run_records table")
        return row[0]
