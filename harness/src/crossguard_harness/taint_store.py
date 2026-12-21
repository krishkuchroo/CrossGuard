"""The session's taint labels: an append-only file and an in-memory set that only grows (D-12).

A label is appended and flushed to disk before the policy engine is asked. There is no
member that removes a label, truncates the file or rewrites it: the only way a label
leaves the set is the end of the session.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Iterable
from datetime import datetime

TAINT_STORE_NAME = "taint.jsonl"
STARTED_MARKER_NAME = "pdp.started"

NO_ROOT_SESSION = "no_root_session"
FOREIGN_ROOT_SESSION = "foreign_root_session"
SEQ_GAP = "seq_gap"
STORE_MISSING = "taint_store_missing"
STORE_UNREADABLE = "taint_store_unreadable"

_APPEND_FLAGS = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW


class TaintStore:
    """The labels of one root session, kept in memory and in ``taint.jsonl``."""

    def __init__(
        self,
        path: str,
        root_session: str,
        clock: Callable[[], datetime],
        labels: Iterable[str] = (),
    ) -> None:
        self._path = path
        self._root_session = root_session
        self._clock = clock
        self._labels: set[str] = set(labels)

    @classmethod
    def open(
        cls, session_dir: str, root_session: str, *, clock: Callable[[], datetime]
    ) -> TaintStore:
        """A fresh session gets an empty store and the started marker."""
        path = os.path.join(session_dir, TAINT_STORE_NAME)
        store = cls(path, root_session, clock)
        store._append([])
        marker = os.path.join(session_dir, STARTED_MARKER_NAME)
        fd = os.open(marker, _APPEND_FLAGS, 0o600)
        os.close(fd)
        return store

    @property
    def path(self) -> str:
        return self._path

    def labels(self) -> frozenset[str]:
        return frozenset(self._labels)

    def add(self, labels: Iterable[str]) -> frozenset[str]:
        """Record labels; return those that were new. Each is on disk before this returns."""
        new = frozenset(labels) - self._labels
        if new:
            self._labels |= new
            self._append(sorted(new))
        return new

    def check_present(self) -> None:
        """Taint the session when the store file is gone, and write the labels back."""
        if not os.path.lexists(self._path):
            self._labels.add(STORE_MISSING)
            self._append(sorted(self._labels))

    def _append(self, labels: Iterable[str]) -> None:
        stamp = self._clock().isoformat()
        lines = [
            json.dumps({"label": label, "root_session": self._root_session, "ts": stamp}) + "\n"
            for label in labels
        ]
        fd = os.open(self._path, _APPEND_FLAGS, 0o600)
        try:
            if lines:
                os.write(fd, "".join(lines).encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
