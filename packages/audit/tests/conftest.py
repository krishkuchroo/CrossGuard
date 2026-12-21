"""Fixtures for the audit tests: one ``store`` fixture run over every store kind.

The Postgres kind runs only when ``CROSSGUARD_TEST_POSTGRES_DSN`` names a database the tests
may create schemas in. Each test gets its own schema (generated name, dropped afterwards);
nothing else in the database is touched.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from typing import cast
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from psycopg.rows import TupleRow

from crossguard_audit import ChainStore, MemoryChainStore, PostgresChainStore, SqliteChainStore
from crossguard_audit.postgres_store import Connect

POSTGRES_DSN_ENV = "CROSSGUARD_TEST_POSTGRES_DSN"

STORE_KINDS: list[object] = [
    "memory",
    "sqlite",
    pytest.param(
        "postgres",
        marks=[
            pytest.mark.integration,
            pytest.mark.skipif(
                not os.environ.get(POSTGRES_DSN_ENV),
                reason=f"set {POSTGRES_DSN_ENV} to run the Postgres store tests",
            ),
        ],
    ),
]
"""Store kinds the ``store`` fixture runs over."""


@pytest.fixture
def postgres_connect() -> Iterator[Connect]:
    """A connect callable bound to a fresh schema; the schema is dropped afterwards."""
    dsn = os.environ.get(POSTGRES_DSN_ENV)
    if not dsn:
        pytest.skip(f"set {POSTGRES_DSN_ENV} to run the Postgres store tests")
    name = "crossguard_test_" + uuid4().hex
    options = f"-c search_path={name}"

    def connect() -> psycopg.Connection[TupleRow]:
        return psycopg.connect(dsn, options=options)

    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(name)))
    try:
        yield connect
    finally:
        with psycopg.connect(dsn, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(name)))


@pytest.fixture(params=STORE_KINDS)
def store(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[ChainStore]:
    kind = cast("str", request.param)
    made: ChainStore
    if kind == "memory":
        made = MemoryChainStore()
    elif kind == "sqlite":
        made = SqliteChainStore(tmp_path / "audit.db")
    elif kind == "postgres":
        connect = cast("Connect", request.getfixturevalue("postgres_connect"))
        made = PostgresChainStore(connect=connect)
    else:
        raise ValueError(f"unknown store kind {kind!r}")
    made.ensure_schema()
    yield made
