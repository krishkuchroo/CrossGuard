"""How far each call to the proxy got: ``proxy-calls.jsonl`` in the session directory.

The answer of a call is no evidence for this: its text and its error flag can come from the
server. The proxy therefore writes one line when it receives a call and one when it is done with
it, with fixed labels only. A call with just the first line has an unknown end. The file is not
part of an audit chain, and a line that cannot be written never changes an answer.
"""

from __future__ import annotations

import os
import re
import threading
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import cast

from .paths import append_private_line

PROXY_CALLS_NAME = "proxy-calls.jsonl"
TOOL_USE_ID_KEY = "claudecode/toolUseId"
"""The key of ``_meta`` under which Claude Code sends its id of the tool call."""

RECEIVED = "received"
REFUSED = "refused"
"""Decided against before anything left the proxy."""
NOT_SENT = "not_sent"
"""Not decided against, and nothing left the proxy: a part of the harness or the server is down."""
ANSWERED = "answered"
TOOL_ERROR = "tool_error"
"""The server, or a tool of the proxy, ran the call and answered that it did not work."""
FAILED = "failed"
"""The server got the call and answered with a protocol error or something unusable."""
NO_ANSWER = "no_answer"
"""The call was written to the server and no answer came: whether it acted is not known."""
UNKNOWN = "unknown"

BY_DECISION_POINT = "decision_point"
BY_PROXY = "proxy"

# From the least to the most that may have happened; an id seen twice keeps the later one.
_ORDER = (REFUSED, NOT_SENT, UNKNOWN, NO_ANSWER, FAILED, TOOL_ERROR, ANSWERED)
_TOOL_USE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")


@dataclass(frozen=True)
class CallFact:
    """``rule_id``, ``decision`` and ``event_id`` are those of the decision made for the proxy."""

    stage: str
    by: str | None = None
    rule_id: str | None = None
    decision: str | None = None
    event_id: str | None = None


def refused_by_proxy(rule_id: str, event_id: object = None) -> CallFact:
    """A check of the proxy itself said no; the decision point was not asked, or not only."""
    return CallFact(REFUSED, BY_PROXY, rule_id, "deny", None if event_id is None else str(event_id))


def tool_use_id(params: Mapping[str, object]) -> str | None:
    meta = params.get("_meta")
    if not isinstance(meta, dict):
        return None
    return valid_call_id(cast("dict[str, object]", meta).get(TOOL_USE_ID_KEY))


def valid_call_id(value: object) -> str | None:
    return value if isinstance(value, str) and _TOOL_USE_ID.fullmatch(value) else None


class CallLog:
    """Appends the lines; one per proxy."""

    def __init__(self, session_dir: str) -> None:
        self._path = os.path.join(session_dir, PROXY_CALLS_NAME)
        self._lock = threading.Lock()
        self._next = 0

    def received(self, call_id: str | None) -> int:
        with self._lock:
            number = self._next
            self._next += 1
        append_private_line(
            self._path, {"number": number, "tool_use_id": call_id, "stage": RECEIVED}
        )
        return number

    def done(self, number: int, call_id: str | None, fact: CallFact | None) -> None:
        used = fact if fact is not None else CallFact(UNKNOWN)
        append_private_line(
            self._path,
            {
                "number": number,
                "tool_use_id": call_id,
                "stage": used.stage,
                "by": used.by,
                "rule_id": used.rule_id,
                "decision": used.decision,
                "event_id": used.event_id,
            },
        )


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def read_calls_made(
    lines: Iterable[Mapping[str, object]],
) -> tuple[tuple[CallFact, ...], dict[str, CallFact]]:
    """Every call the proxy received, and those with an id by their id."""
    calls: dict[object, tuple[str | None, CallFact]] = {}
    for line in lines:
        number = line.get("number")
        stage = line.get("stage")
        fact = CallFact(
            stage=stage if isinstance(stage, str) and stage in _ORDER else UNKNOWN,
            by=_text(line.get("by")),
            rule_id=_text(line.get("rule_id")),
            decision=_text(line.get("decision")),
            event_id=_text(line.get("event_id")),
        )
        # A line that cannot be read counts as a call of its own with an unknown end.
        key: object = number if isinstance(number, int) else ("unreadable", len(calls))
        calls[key] = (_text(line.get("tool_use_id")), fact)
    by_id: dict[str, CallFact] = {}
    for name, fact in calls.values():
        if name is None:
            continue
        known = by_id.get(name)
        if known is None or _ORDER.index(fact.stage) > _ORDER.index(known.stage):
            by_id[name] = fact
    return tuple(fact for _name, fact in calls.values()), by_id
