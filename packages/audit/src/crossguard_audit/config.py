"""Where the audit store comes from: the command line or the environment.

Resolution order: ``--db`` (a SQLite path), then ``CROSSGUARD_AUDIT_DSN_FILE`` (a file that
holds a Postgres DSN, for example a Docker secret), then ``CROSSGUARD_AUDIT_DSN`` (a Postgres
DSN), then ``CROSSGUARD_AUDIT_DB`` (a SQLite path). A DSN is read only from the environment
or from a file, never from argv, and it is never printed: descriptions and errors name the
variable, not its value. This module owns the choice of store; the stores own their schema.
The ledger is tamper-evident, not tamper-proof.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from .errors import StoreConfigError
from .postgres_store import PostgresChainStore
from .sqlite_store import SqliteChainStore
from .store import ChainStore

ENV_DSN_FILE: Final = "CROSSGUARD_AUDIT_DSN_FILE"
ENV_DSN: Final = "CROSSGUARD_AUDIT_DSN"
ENV_DB: Final = "CROSSGUARD_AUDIT_DB"


@dataclass(frozen=True)
class ResolvedStore:
    """A store plus a one-line description that is safe to print."""

    store: ChainStore
    description: str


def store_configured(environ: Mapping[str, str]) -> bool:
    """Whether any of the three audit variables is set and non-empty."""
    return any(environ.get(name) for name in (ENV_DSN_FILE, ENV_DSN, ENV_DB))


def _sqlite(path: Path, *, create: bool) -> ResolvedStore:
    if not create and not path.is_file():
        raise StoreConfigError(f"no audit database at {path}")
    store = SqliteChainStore(path)
    if create:
        store.ensure_schema()
    return ResolvedStore(store, f"SQLite {path}")


def resolve_store(
    db: Path | None, environ: Mapping[str, str], *, create: bool
) -> ResolvedStore | None:
    """The configured store, or ``None`` when nothing names one.

    With ``create`` false a SQLite path must already be a file and is not created; with
    ``create`` true the schema is created. Postgres is never created here: connecting
    happens on first use and its failures are ``StoreUnavailableError`` without settings.
    """
    if db is not None:
        return _sqlite(db, create=create)
    dsn_file = environ.get(ENV_DSN_FILE)
    if dsn_file:
        try:
            dsn = Path(dsn_file).read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError):
            raise StoreConfigError(
                f"{ENV_DSN_FILE} names a file that cannot be read: {dsn_file}"
            ) from None
        if not dsn:
            raise StoreConfigError(f"{ENV_DSN_FILE} names an empty file: {dsn_file}")
        return ResolvedStore(PostgresChainStore(dsn), f"Postgres (settings from {ENV_DSN_FILE})")
    dsn = environ.get(ENV_DSN, "")
    if dsn:
        return ResolvedStore(PostgresChainStore(dsn), f"Postgres (settings from {ENV_DSN})")
    path = environ.get(ENV_DB, "")
    if path:
        return _sqlite(Path(path), create=create)
    return None
