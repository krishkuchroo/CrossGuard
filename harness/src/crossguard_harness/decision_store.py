"""The decision store behind ``get_decision``: what a session may fetch about a decision.

A store answers with ``DecisionRecord.agent_copy()`` and nothing else. The session-local store
reads the session's own audit chains; the platform's store is a seam behind the same protocol
that this phase does not build.
"""

from __future__ import annotations

import contextlib
import json
import os
import stat
from typing import Protocol, cast
from uuid import UUID

from pydantic import TypeAdapter, ValidationError

from crossguard_contracts import (
    AgentDecisionRecord,
    DecisionRecord,
    Identifier,
    verify_stored_event,
)

from .audit_sink import AUDIT_MAX_BYTES

AUDIT_LOG_NAMES: tuple[str, ...] = ("audit.jsonl", "proxy-audit.jsonl")
"""The PDP's chain, then the proxy's own chain."""

_IDENTIFIER = TypeAdapter(Identifier)


class DecisionStore(Protocol):
    def get(self, identifier: str) -> AgentDecisionRecord | None:
        """The agent copy of the decision with this audit event id or subject id, if known."""
        ...


def _acceptable(identifier: str) -> bool:
    if not identifier or identifier != identifier.strip() or "\n" in identifier:
        return False
    try:
        UUID(identifier)
    except ValueError:
        pass
    else:
        return True
    try:
        _IDENTIFIER.validate_python(identifier)
    except ValidationError:
        return False
    return True


def _read_log(path: str) -> list[str]:
    """The lines of one audit file; an absent, symlinked, oversized or odd file gives none."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return []
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return []
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(AUDIT_MAX_BYTES + 1)
    except OSError:
        return []
    finally:
        os.close(fd)
    if len(data) > AUDIT_MAX_BYTES:
        return []
    lines: list[str] = []
    for raw in data.split(b"\n"):
        if not raw:
            continue
        try:
            lines.append(raw.decode("utf-8"))
        except UnicodeDecodeError:
            continue
    return lines


def _as_object(value: object) -> dict[str, object] | None:
    return cast("dict[str, object]", value) if isinstance(value, dict) else None


class SessionDecisionStore:
    """Finds decisions in the session directory's audit files, by event id or subject id."""

    def __init__(self, session_dir: str) -> None:
        self._session_dir = session_dir

    def get(self, identifier: str) -> AgentDecisionRecord | None:
        if not _acceptable(identifier):
            return None
        wanted = {identifier}
        with contextlib.suppress(ValueError):
            wanted.add(str(UUID(identifier)))
        found: AgentDecisionRecord | None = None
        for name in AUDIT_LOG_NAMES:
            for line in _read_log(os.path.join(self._session_dir, name)):
                match = self._match(line, wanted)
                if match is not None:
                    found = match
        return found

    @staticmethod
    def _match(line: str, wanted: set[str]) -> AgentDecisionRecord | None:
        if not verify_stored_event(line):
            return None
        try:
            event = _as_object(json.loads(line))
        except ValueError:
            return None
        if event is None:
            return None
        body = _as_object(event.get("body"))
        record = None if body is None else _as_object(body.get("decision_record"))
        event_id = event.get("event_id")
        if record is None or not isinstance(event_id, str):
            return None
        subject = _as_object(record.get("subject"))
        subject_id = None if subject is None else subject.get("id")
        if event_id not in wanted and subject_id not in wanted:
            return None
        try:
            return DecisionRecord.model_validate(
                {**record, "audit_event_id": event_id}
            ).agent_copy()
        except ValidationError:
            return None
