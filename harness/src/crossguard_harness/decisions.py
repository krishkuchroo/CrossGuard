"""``crossguard-harness decisions``: the recorded decisions of sessions, without any argument.

One JSON object per decision: its number, the tool's name, the decision, what applied, the rule
id, whether a person was asked, and whether the rule or a fault of the harness gave the answer.
Command text, paths, hosts, reasons and digests are not printed. It writes nothing.
"""

from __future__ import annotations

import argparse
import json
import os
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, field
from typing import cast

from .audit_sink import AUDIT_LOG_NAME
from .base import HarnessError
from .hook import HOOK_CALLS_NAME, HOOK_ERRORS_NAME
from .paths import resolve_harness_home
from .pdp import ANSWER_KIND, SESSION_MISMATCH_RULE
from .policy_engine import ENGINE_UNAVAILABLE_RULE
from .proxy_calls import NOT_SENT, PROXY_CALLS_NAME, CallFact, read_calls_made
from .proxy_policy import PROXY_AUDIT_LOG_NAME, RULE_PDP_UNAVAILABLE
from .why import SESSION_ID_PATTERN, WhyDeps, chain_is_intact, plain, read_audit_lines, session_ids

EXIT_FOUND = 0
EXIT_NOT_FOUND = 1
EXIT_USAGE = 2
EXIT_CHAIN_BROKEN = 3

CAUSE_POLICY = "policy"
CAUSE_HARNESS_ERROR = "harness_error"
HARNESS_ERROR_RULES: frozenset[str] = frozenset(
    {
        ENGINE_UNAVAILABLE_RULE,
        SESSION_MISMATCH_RULE,
        RULE_PDP_UNAVAILABLE,
        "proxy.server_unavailable",
        "proxy.tool_invalid",
        "proxy.circuit_open",
        "proxy.upstream_failed",
    }
)
"""Refusals given because a part of the harness, or a server behind it, did not work."""

RULE_NO_ANSWER = "hook.no_answer"
"""Stands for a hook that ran out of time or was stopped; the hook itself cannot write it."""

_LOGS = (("decision_point", AUDIT_LOG_NAME), ("proxy", PROXY_AUDIT_LOG_NAME))


@dataclass(frozen=True)
class DecisionRow:
    """One recorded decision. ``number`` counts from 0 within ``log``."""

    session: str
    log: str
    number: int
    source: str
    tool: str
    decision: str
    effective_decision: str
    rule_id: str
    cause: str
    asked: bool
    mode: str | None
    answer: str | None = None
    """``yes`` when the call ran after the question. ``none`` stands for a no as well as for no
    answer: nothing tells the two apart. None when nobody was asked."""
    outside_before: tuple[str, ...] = ()
    """What the session had read from outside before the call."""


@dataclass(frozen=True)
class RecordedCall:
    """A row and the hook call it answers: the agent's session id and the sequence number."""

    row: DecisionRow
    call: tuple[str, int] | None


@dataclass(frozen=True)
class SessionDecisions:
    calls: tuple[RecordedCall, ...]
    hook_errors: tuple[str, ...]
    chains_intact: bool
    call_ids: Mapping[str, tuple[str, int]] = field(default_factory=dict[str, tuple[str, int]])
    """The hook call each tool call id belongs to."""
    unanswered: frozenset[str] = frozenset()
    """The ids of calls for which the hook was stopped before its answer was out."""
    proxy_calls: tuple[CallFact, ...] = ()
    """How far each call to the proxy got."""
    proxy_calls_by_id: Mapping[str, CallFact] = field(default_factory=dict[str, CallFact])

    def faults_without_record(self) -> list[tuple[str, str]]:
        """Calls that a fault of the harness stopped, and that no decision row shows as such.

        A hook that was stopped before it answered may have a decision, even one that allows the
        call. The agent never got it and blocked the call.
        """
        proxy = [call.rule_id or "" for call in self.proxy_calls if call.stage == NOT_SENT]
        counted = {item.call for item in self.calls if item.row.cause == CAUSE_HARNESS_ERROR}
        stopped = sum(self.call_ids[name] not in counted for name in self.unanswered)
        return [
            *(("hook", rule) for rule in self.hook_errors),
            *(("hook", RULE_NO_ANSWER) for _ in range(stopped)),
            *(("proxy_call", plain(rule)[:200]) for rule in proxy),
        ]

    def hook_log_complete(self) -> bool:
        """False when a hook decision has no call id: other calls may lack theirs as well."""
        known = set(self.call_ids.values())
        return all(item.call is None or item.call in known for item in self.calls)


def _object(value: object) -> Mapping[str, object]:
    return cast("dict[str, object]", value) if isinstance(value, dict) else {}


def _text(value: object) -> str:
    return plain(value)[:200] if isinstance(value, str) else ""


def _call_key(value: Mapping[str, object]) -> tuple[str, int] | None:
    session, seq = value.get("session_id"), value.get("seq")
    return (session, seq) if isinstance(session, str) and isinstance(seq, int) else None


def _json_lines(path: str, warn: Callable[[str], None]) -> list[Mapping[str, object]]:
    found: list[Mapping[str, object]] = []
    for line in read_audit_lines(path, warn) or []:
        try:
            found.append(_object(json.loads(line)))
        except ValueError:
            found.append({})
    return found


def _answered_questions(lines: Iterable[str]) -> frozenset[str]:
    """The event ids of the questions that a person said yes to."""
    found: set[str] = set()
    for line in lines:
        try:
            body = _object(_object(json.loads(line)).get("body"))
        except ValueError:
            continue
        question = body.get("question")
        if body.get("kind") == ANSWER_KIND and isinstance(question, str):
            found.add(question)
    return frozenset(found)


def _recorded_call(
    session: str, log: str, line: str, answered: frozenset[str]
) -> RecordedCall | None:
    try:
        event = _object(json.loads(line))
    except ValueError:
        return None
    body = _object(event.get("body"))
    record = _object(body.get("decision_record"))
    number = event.get("seq")
    if not record or not isinstance(number, int):
        return None
    request = _object(body.get("request"))
    rule_id = _text(record.get("rule_id"))
    effective = _text(body.get("effective_decision"))
    asked = effective == "require_approval"
    outside = body.get("outside_before")
    return RecordedCall(
        row=DecisionRow(
            session=session,
            log=log,
            number=number,
            source=_text(request.get("source")) or log,
            tool=_text(request.get("tool")) or _text(body.get("tool")),
            decision=_text(record.get("decision")),
            effective_decision=effective,
            rule_id=rule_id,
            cause=CAUSE_HARNESS_ERROR if rule_id in HARNESS_ERROR_RULES else CAUSE_POLICY,
            asked=asked,
            mode=_text(body.get("mode")) or None,
            answer=("yes" if event.get("event_id") in answered else "none") if asked else None,
            outside_before=tuple(_text(kind) for kind in cast("list[object]", outside))
            if isinstance(outside, list)
            else (),
        ),
        call=_call_key(request) if request.get("source") == "hook" else None,
    )


def read_session(session_dir: str, warn: Callable[[str], None]) -> SessionDecisions:
    """The decisions of one session directory, in the order each log holds them."""
    session = os.path.basename(session_dir)
    calls: list[RecordedCall] = []
    intact = True
    for log, name in _LOGS:
        lines = read_audit_lines(os.path.join(session_dir, name), warn)
        if lines is None:
            continue
        intact = intact and chain_is_intact(lines)
        answered = _answered_questions(lines)
        found = (_recorded_call(session, log, line, answered) for line in lines)
        calls.extend(call for call in found if call is not None)
    errors = _json_lines(os.path.join(session_dir, HOOK_ERRORS_NAME), warn)
    call_ids: dict[str, tuple[str, int]] = {}
    unanswered: set[str] = set()
    for entry in _json_lines(os.path.join(session_dir, HOOK_CALLS_NAME), warn):
        name, key = entry.get("tool_use_id"), _call_key(entry)
        if isinstance(name, str) and key is not None:
            call_ids[name] = key
            if entry.get("answered") is False:
                unanswered.add(name)
            else:
                unanswered.discard(name)
    proxy_calls, by_id = read_calls_made(
        _json_lines(os.path.join(session_dir, PROXY_CALLS_NAME), warn)
    )
    return SessionDecisions(
        calls=tuple(calls),
        hook_errors=tuple(_text(entry.get("rule_id")) for entry in errors),
        chains_intact=intact,
        call_ids=call_ids,
        unanswered=frozenset(unanswered),
        proxy_calls=proxy_calls,
        proxy_calls_by_id=by_id,
    )


def add_arguments(parser: argparse.ArgumentParser) -> None:
    chosen = parser.add_mutually_exclusive_group(required=True)
    chosen.add_argument("--session", default=None, help="a session directory id")
    chosen.add_argument("--all", action="store_true", help="every session under the harness home")
    parser.add_argument("--home", default=None, help="the harness home to read")


def run(args: argparse.Namespace, deps: WhyDeps) -> int:
    session: str | None = args.session
    if session is not None and SESSION_ID_PATTERN.fullmatch(session) is None:
        print("crossguard harness decisions: not a session id", file=deps.stderr)
        return EXIT_USAGE
    try:
        home = resolve_harness_home(
            explicit=args.home or deps.harness_home,
            environ=deps.environ,
            user_home=deps.user_home,
        )
    except HarnessError as error:
        print(f"crossguard harness decisions: {error.message}", file=deps.stderr)
        return EXIT_USAGE

    def warn(message: str) -> None:
        print(message, file=deps.stderr)

    status = EXIT_NOT_FOUND
    broken = False
    for name in session_ids(home, session):
        found = read_session(os.path.join(home, "sessions", name), warn)
        for call in found.calls:
            print(json.dumps(asdict(call.row), sort_keys=True), file=deps.stdout)
            status = EXIT_FOUND
        for log, rule_id in found.faults_without_record():
            row = {"cause": CAUSE_HARNESS_ERROR, "log": log, "rule_id": rule_id, "session": name}
            print(json.dumps(row, sort_keys=True), file=deps.stdout)
            status = EXIT_FOUND
        if not found.chains_intact:
            warn(f"crossguard harness decisions: session {name}: the audit chain does not verify")
            broken = True
    return EXIT_CHAIN_BROKEN if broken else status
