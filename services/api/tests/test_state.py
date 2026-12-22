"""One behaviour suite over the memory and SQLite state stores."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest

from crossguard_api.db import (
    PostgresDatabase,
    SqliteDatabase,
    StateConflictError,
    StateUnavailableError,
)
from crossguard_api.state import AttemptStatus, MemoryStateStore, SqlStateStore, StateStore
from crossguard_pipeline import EntryPoint
from crossguard_testkit.examples import run_record

REPO = "example-org/acme-ledger"
HEAD_A = "a" * 40
HEAD_B = "b" * 40


def _memory(_tmp_path: Path) -> StateStore:
    return MemoryStateStore()


def _sqlite(tmp_path: Path) -> StateStore:
    store = SqlStateStore(SqliteDatabase(tmp_path / "state.db"))
    store.ensure_schema()
    return store


@pytest.fixture(params=[_memory, _sqlite], ids=["memory", "sqlite"])
def store(request: pytest.FixtureRequest, tmp_path: Path) -> StateStore:
    factory: Callable[[Path], StateStore] = request.param
    return factory(tmp_path)


def _begin(store: StateStore, head: str, number: int, pr: int = 7) -> str:
    run_id = f"pr:{REPO}:{pr}:{head}:{number}"
    store.begin_attempt(run_id, REPO, pr, head, number, EntryPoint.PULL_REQUEST_EVENT)
    return run_id


def test_record_delivery_is_true_once(store: StateStore) -> None:
    assert store.record_delivery("d-1") is True
    assert store.record_delivery("d-1") is False
    assert store.record_delivery("d-2") is True


def test_begun_at_is_known_for_a_begun_attempt_only(store: StateStore) -> None:
    before = datetime.now(UTC)
    begun = store.begun_at(_begin(store, HEAD_A, 1))
    assert begun is not None and before <= begun <= datetime.now(UTC)
    assert store.begun_at("pr:unknown") is None


def test_attempt_numbers_follow_the_head_sha(store: StateStore) -> None:
    assert store.next_attempt(REPO, 7, HEAD_A) == 1
    _begin(store, HEAD_A, 1)
    assert store.next_attempt(REPO, 7, HEAD_A) == 2
    assert store.next_attempt(REPO, 7, HEAD_B) == 1
    assert store.next_attempt(REPO, 8, HEAD_A) == 1


def test_a_repeated_attempt_number_conflicts(store: StateStore) -> None:
    _begin(store, HEAD_A, 1)
    with pytest.raises(StateConflictError):
        store.begin_attempt("another-run", REPO, 7, HEAD_A, 1, EntryPoint.RECONCILER)


def test_in_flight_lists_unended_attempts_of_one_pull_request(store: StateStore) -> None:
    first = _begin(store, HEAD_A, 1)
    second = _begin(store, HEAD_A, 2)
    _begin(store, HEAD_A, 1, pr=8)
    assert [row.run_id for row in store.in_flight(REPO, 7)] == [first, second]
    row = store.in_flight(REPO, 7)[0]
    assert (row.repo, row.pr_number, row.head_sha, row.attempt) == (REPO, 7, HEAD_A, 1)
    assert row.entry is EntryPoint.PULL_REQUEST_EVENT
    assert row.status is None
    assert store.end_attempt(first, AttemptStatus.SUPERSEDED) is True
    assert [r.run_id for r in store.in_flight(REPO, 7)] == [second]


def test_end_attempt_applies_once(store: StateStore) -> None:
    run_id = _begin(store, HEAD_A, 1)
    assert store.end_attempt(run_id, AttemptStatus.COMPLETED) is True
    assert store.end_attempt(run_id, AttemptStatus.FAILED) is False
    assert store.end_attempt("never-begun", AttemptStatus.FAILED) is False
    assert store.in_flight(REPO, 7) == ()


def test_attempts_to_sweep_are_those_begun_in_the_window_and_not_marked(store: StateStore) -> None:
    first = _begin(store, HEAD_A, 1)
    second = _begin(store, HEAD_B, 1)
    other_pull_request = _begin(store, HEAD_A, 1, pr=8)
    store.end_attempt(first, AttemptStatus.SUPERSEDED)  # ended or not makes no difference
    hour = timedelta(hours=1)
    now = datetime.now(UTC)

    def found(after: datetime, before: datetime, limit: int = 10) -> list[str]:
        rows = store.attempts_to_sweep(REPO, begun_after=after, begun_before=before, limit=limit)
        return [row.run_id for row in rows]

    assert found(now - hour, now + hour) == [first, second, other_pull_request]
    assert found(now - hour, now + hour, limit=2) == [first, second]
    assert found(now - 2 * hour, now - hour) == []
    assert found(now + hour, now + 2 * hour) == []
    assert (
        store.attempts_to_sweep(
            "example-org/other", begun_after=now - hour, begun_before=now + hour, limit=10
        )
        == ()
    )
    store.mark_swept(first)
    store.mark_swept(first)  # repeatable
    assert found(now - hour, now + hour) == [second, other_pull_request]


def test_run_record_round_trips_the_stored_json(store: StateStore) -> None:
    record = run_record()
    assert store.run_record(record.run_id) is None
    store.save_run_record(record)
    store.save_run_record(record)
    stored = store.run_record(record.run_id)
    assert stored == record.model_dump_json()


def test_postgres_connection_failure_hides_the_settings() -> None:
    marker = "marker-host-0044"

    def refuse() -> psycopg.Connection[tuple[object, ...]]:
        raise psycopg.OperationalError(marker)

    store = SqlStateStore(PostgresDatabase(connect=refuse))
    with pytest.raises(StateUnavailableError) as caught:
        store.record_delivery("d-1")
    assert marker not in str(caught.value)
    assert marker not in repr(PostgresDatabase("host=" + marker))
    with pytest.raises(ValueError, match="exactly one"):
        PostgresDatabase()
