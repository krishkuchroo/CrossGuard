"""The content store: stage inputs and outputs travel by SHA-256 digest, not by value.

``put`` returns the lower-case hex SHA-256 of the body and is idempotent. ``get`` re-hashes what
it read and raises ``ContentMismatch`` when the text no longer matches its digest, so a blob
altered in storage is refused rather than used. The digest says the text is unchanged since it
was stored; it does not say the text is true.
"""

from __future__ import annotations

import hashlib
import re
import threading
from typing import Final, LiteralString, Protocol

from crossguard_api.db import Database

from .messages import DIGEST_RE

KIND_RE: Final = re.compile(r"^[a-z_]{1,32}$")


class ContentMismatch(Exception):
    """A stored body does not hash to the digest it was stored under."""


class ContentMissing(LookupError):
    """No body is stored under the digest, or the digest is not a digest."""


class ContentStore(Protocol):
    def put(self, kind: str, body: str) -> str:
        """Store ``body`` and return its SHA-256 hex digest. Repeating a put changes nothing."""
        ...

    def get(self, digest: str) -> str:
        """The body stored under ``digest``; ``ContentMissing`` or ``ContentMismatch``."""
        ...


def digest_of(body: str) -> str:
    return hashlib.sha256(body.encode()).hexdigest()


def check_kind(kind: str) -> None:
    if KIND_RE.fullmatch(kind) is None:
        raise ValueError("a content kind is 1 to 32 lower-case letters and underscores")


def check_digest(digest: str) -> None:
    if DIGEST_RE.fullmatch(digest) is None:
        raise ContentMissing("not a content digest")


def verify_body(digest: str, body: str) -> str:
    if digest_of(body) != digest:
        raise ContentMismatch("a stored body does not match its digest")
    return body


class MemoryContentStore:
    """A lock-guarded in-process store. ``blobs`` lets a test hold the backing dict."""

    def __init__(self, blobs: dict[str, tuple[str, str]] | None = None) -> None:
        self._lock = threading.Lock()
        self._blobs: dict[str, tuple[str, str]] = {} if blobs is None else blobs

    def put(self, kind: str, body: str) -> str:
        check_kind(kind)
        digest = digest_of(body)
        with self._lock:
            self._blobs.setdefault(digest, (kind, body))
        return digest

    def get(self, digest: str) -> str:
        check_digest(digest)
        with self._lock:
            found = self._blobs.get(digest)
        if found is None:
            raise ContentMissing("no content is stored under this digest")
        return verify_body(digest, found[1])


_SCHEMA: Final[LiteralString] = (
    "CREATE TABLE IF NOT EXISTS run_blobs ("
    "digest TEXT PRIMARY KEY, "
    "kind TEXT NOT NULL, "
    "body TEXT NOT NULL)"
)
_INSERT: Final[LiteralString] = (
    "INSERT INTO run_blobs (digest, kind, body) VALUES (?, ?, ?) ON CONFLICT (digest) DO NOTHING"
)
_SELECT: Final[LiteralString] = "SELECT body FROM run_blobs WHERE digest = ?"


class SqlContentStore:
    """A ``ContentStore`` over any ``Database``. Call ``ensure_schema`` once at startup."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def ensure_schema(self) -> None:
        with self._db.transaction() as tx:
            tx.lock_schema()
            tx.execute(_SCHEMA)

    def put(self, kind: str, body: str) -> str:
        check_kind(kind)
        digest = digest_of(body)
        with self._db.transaction() as tx:
            tx.execute(_INSERT, (digest, kind, body))
        return digest

    def get(self, digest: str) -> str:
        check_digest(digest)
        with self._db.transaction() as tx:
            row = tx.fetchone(_SELECT, (digest,))
        if row is None:
            raise ContentMissing("no content is stored under this digest")
        body = row[0]
        if not isinstance(body, str):
            raise TypeError("unexpected column type in the run_blobs table")
        return verify_body(digest, body)
