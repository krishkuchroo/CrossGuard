"""The session audit sink: a hash-chained ``audit.jsonl`` written by one process.

``AuditSink`` is the contract of ``crossguard_pipeline.AuditSinkPort``, restated here so the
harness does not import the pipeline (D-16). The sink places a draft on the chain, appends
the event's stored JSON, flushes it to disk, and only then advances its position.
"""

from __future__ import annotations

import json
import os
from typing import Protocol, cast

from crossguard_contracts import AuditEvent, AuditEventDraft, seal_event, verify_stored_chain

from .base import HarnessError

AUDIT_LOG_NAME = "audit.jsonl"


AUDIT_MAX_BYTES = 256 * 1024 * 1024


class AuditLogBroken(HarnessError):
    """The existing audit log does not form an intact chain."""


class AuditSink(Protocol):
    def emit(self, draft: AuditEventDraft) -> AuditEvent: ...


class SessionAuditSink:
    def __init__(self, path: str, *, seq: int = 0, head: str | None = None) -> None:
        self._path = path
        self._seq = seq
        self._head = head

    @classmethod
    def open(cls, path: str) -> SessionAuditSink:
        """Continue the chain in ``path`` (absent: start a new one); refuse a broken chain."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return cls(path)
        except OSError as error:
            raise AuditLogBroken(f"the audit log is unreadable: {error.strerror}") from error
        try:
            with os.fdopen(fd, "rb") as handle:
                data = handle.read(AUDIT_MAX_BYTES + 1)
        except OSError as error:
            raise AuditLogBroken(f"the audit log is unreadable: {error.strerror}") from error
        if len(data) > AUDIT_MAX_BYTES:
            raise AuditLogBroken("the audit log is too large to check")
        try:
            lines = [raw.decode("utf-8") for raw in data.split(b"\n") if raw]
        except UnicodeDecodeError as error:
            raise AuditLogBroken("the audit log is not UTF-8 text") from error
        if not verify_stored_chain(lines):
            raise AuditLogBroken(
                "the audit log does not form an intact hash chain",
                remedy="keep the file for inspection and start a new session",
            )
        head: str | None = None
        if lines:
            last = cast("dict[str, object]", json.loads(lines[-1]))
            head = str(last["hash"])
        return cls(path, seq=len(lines), head=head)

    def emit(self, draft: AuditEventDraft) -> AuditEvent:
        event = seal_event(draft, seq=self._seq, prev_hash=self._head)
        line = (event.to_stored_json() + "\n").encode("utf-8")
        fd = os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            if os.write(fd, line) != len(line):
                raise OSError("the audit event was not written in full")
            os.fsync(fd)
        finally:
            os.close(fd)
        self._seq += 1
        self._head = event.hash
        return event
