"""The content stores: digests on put, re-hash on get, in memory and over SQL."""

from __future__ import annotations

import hashlib
import sqlite3
from contextlib import AbstractContextManager
from pathlib import Path

import pytest

from crossguard_api.db import Database, SqliteDatabase, Tx
from crossguard_worker.refs import (
    ContentMismatch,
    ContentMissing,
    ContentStore,
    MemoryContentStore,
    SqlContentStore,
)

BODY = '{"value": "stored text"}'
DIGEST = hashlib.sha256(BODY.encode()).hexdigest()


class CountingDatabase:
    """Counts transactions so a test can show a call never reached the database."""

    def __init__(self, inner: Database) -> None:
        self._inner = inner
        self.transactions = 0

    def transaction(self) -> AbstractContextManager[Tx]:
        self.transactions += 1
        return self._inner.transaction()


def sql_store(tmp_path: Path) -> tuple[SqlContentStore, Path]:
    path = tmp_path / "state.db"
    store = SqlContentStore(SqliteDatabase(path))
    store.ensure_schema()
    return store, path


def rows(path: Path) -> list[tuple[str, str, str]]:
    with sqlite3.connect(path) as conn:
        return conn.execute("SELECT digest, kind, body FROM run_blobs").fetchall()


def exercise(store: ContentStore) -> None:
    assert store.put("scan", BODY) == DIGEST
    assert store.put("scan", BODY) == DIGEST
    assert store.get(DIGEST) == BODY


def test_memory_store_returns_the_sha256_and_is_idempotent() -> None:
    exercise(MemoryContentStore())


def test_memory_store_refuses_a_body_that_no_longer_matches() -> None:
    blobs: dict[str, tuple[str, str]] = {}
    store = MemoryContentStore(blobs)
    store.put("scan", BODY)
    blobs[DIGEST] = ("scan", BODY + " altered")
    with pytest.raises(ContentMismatch):
        store.get(DIGEST)


def test_memory_store_refuses_absent_and_malformed_digests() -> None:
    store = MemoryContentStore()
    with pytest.raises(ContentMissing):
        store.get("0" * 64)
    for bad in ("", "abc", DIGEST.upper(), DIGEST + "0", "../" + DIGEST[:61]):
        with pytest.raises(ContentMissing):
            store.get(bad)


def test_a_kind_must_be_lower_case_letters_and_underscores(tmp_path: Path) -> None:
    for store in (MemoryContentStore(), sql_store(tmp_path)[0]):
        for bad in ("", "Scan", "scan-1", "x" * 33, "a b"):
            with pytest.raises(ValueError, match="content kind"):
                store.put(bad, BODY)


def test_sql_store_returns_the_sha256_and_is_idempotent(tmp_path: Path) -> None:
    store, path = sql_store(tmp_path)
    exercise(store)
    assert rows(path) == [(DIGEST, "scan", BODY)]


def test_sql_store_keeps_the_first_kind_on_a_repeat_put(tmp_path: Path) -> None:
    store, path = sql_store(tmp_path)
    store.put("scan", BODY)
    store.put("policy", BODY)
    assert [kind for _, kind, _ in rows(path)] == ["scan"]


def test_sql_store_refuses_a_body_changed_behind_its_back(tmp_path: Path) -> None:
    store, path = sql_store(tmp_path)
    store.put("scan", BODY)
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE run_blobs SET body = ? WHERE digest = ?", (BODY + "x", DIGEST))
    with pytest.raises(ContentMismatch):
        store.get(DIGEST)


def test_sql_store_refuses_an_absent_digest(tmp_path: Path) -> None:
    store, _ = sql_store(tmp_path)
    with pytest.raises(ContentMissing):
        store.get("0" * 64)


def test_sql_store_refuses_a_malformed_digest_before_any_query(tmp_path: Path) -> None:
    counting = CountingDatabase(SqliteDatabase(tmp_path / "state.db"))
    store = SqlContentStore(counting)
    store.ensure_schema()
    before = counting.transactions
    for bad in ("' OR '1'='1", "", "z" * 64):
        with pytest.raises(ContentMissing):
            store.get(bad)
    assert counting.transactions == before
    # positive control: a well-formed digest does reach the database
    with pytest.raises(ContentMissing):
        store.get("0" * 64)
    assert counting.transactions == before + 1
