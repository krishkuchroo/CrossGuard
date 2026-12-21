"""Fixtures for the audit tests: one ``store`` fixture run over every store kind."""

from __future__ import annotations

from pathlib import Path
from typing import cast

import pytest

from crossguard_audit import ChainStore, MemoryChainStore, SqliteChainStore

STORE_KINDS: list[str] = ["memory", "sqlite"]
"""Store kinds the ``store`` fixture runs over; the Postgres plan adds its own entry."""


@pytest.fixture(params=STORE_KINDS)
def store(request: pytest.FixtureRequest, tmp_path: Path) -> ChainStore:
    kind = cast("str", request.param)
    made: ChainStore
    if kind == "memory":
        made = MemoryChainStore()
    elif kind == "sqlite":
        made = SqliteChainStore(tmp_path / "audit.db")
    else:
        raise ValueError(f"unknown store kind {kind!r}")
    made.ensure_schema()
    return made
