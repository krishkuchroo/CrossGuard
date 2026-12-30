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


def _load(path: str) -> tuple[set[str], bool, bool, bool]:
    """The labels in the file, whether any line is bad, whether the last line is torn, and
    whether the file exists at all."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return set(), False, False, False
    except OSError:
        return set(), True, False, True
    try:
        with os.fdopen(fd, "rb") as handle:
            data = handle.read()
    except OSError:
        return set(), True, False, True
    labels: set[str] = set()
    damaged = False
    for raw in data.split(b"\n"):
        if not raw.strip():
            continue
        label = _label_of(raw)
        if label is None:
            damaged = True
        else:
            labels.add(label)
    torn = bool(data) and not data.endswith(b"\n")
    return labels, damaged or torn, torn, True


def _label_of(raw: bytes) -> str | None:
    try:
        parsed: object = json.loads(raw.decode("utf-8"))
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    label: object = parsed.get("label")  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
    return label if isinstance(label, str) else None


def recorded_labels(session_dir: str) -> frozenset[str] | None:
    """The labels another session left, or None when its record is missing or damaged."""
    labels, damaged, _torn, present = _load(os.path.join(session_dir, TAINT_STORE_NAME))
    return frozenset(labels) if present and not damaged else None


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
        self._needs_newline = False

    @classmethod
    def open(
        cls, session_dir: str, root_session: str, *, clock: Callable[[], datetime]
    ) -> TaintStore:
        """Reload a store, or start an empty one for a fresh session.

        A store that is gone although the session had started, or that holds a line that
        is not a label, taints the session; labels that can be read are kept.
        """
        path = os.path.join(session_dir, TAINT_STORE_NAME)
        marker = os.path.join(session_dir, STARTED_MARKER_NAME)
        labels, damaged, torn, present = _load(path)
        store = cls(path, root_session, clock, labels)
        if present:
            store._needs_newline = torn
            if damaged:
                store.add([STORE_UNREADABLE])
        elif os.path.lexists(marker):
            store.add([STORE_MISSING])
        else:
            store._append([])
        if not os.path.lexists(marker):
            os.close(os.open(marker, _APPEND_FLAGS, 0o600))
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
            self._needs_newline = False
            self._append(sorted(self._labels))

    def _append(self, labels: Iterable[str]) -> None:
        stamp = self._clock().isoformat()
        lines = [
            json.dumps({"label": label, "root_session": self._root_session, "ts": stamp}) + "\n"
            for label in labels
        ]
        if lines and self._needs_newline:
            lines.insert(0, "\n")
        fd = os.open(self._path, _APPEND_FLAGS, 0o600)
        try:
            if lines:
                data = "".join(lines).encode("utf-8")
                if os.write(fd, data) != len(data):
                    raise OSError("the taint labels were not written in full")
                self._needs_newline = False
            os.fsync(fd)
        finally:
            os.close(fd)
