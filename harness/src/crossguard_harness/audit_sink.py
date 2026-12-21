"""The session audit sink: a hash-chained ``audit.jsonl`` written by one process.

``AuditSink`` is the contract of ``crossguard_pipeline.AuditSinkPort``, restated here so the
harness does not import the pipeline (D-16). The sink places a draft on the chain, appends
the event's stored JSON, flushes it to disk, and only then advances its position.
"""

from __future__ import annotations

import os
from typing import Protocol

from crossguard_contracts import AuditEvent, AuditEventDraft, seal_event

AUDIT_LOG_NAME = "audit.jsonl"


class AuditSink(Protocol):
    def emit(self, draft: AuditEventDraft) -> AuditEvent: ...


class SessionAuditSink:
    def __init__(self, path: str, *, seq: int = 0, head: str | None = None) -> None:
        self._path = path
        self._seq = seq
        self._head = head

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
