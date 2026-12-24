"""``crossguard-harness replay``: tool calls played through a whole protected session.

The real executable runs with the settings, hook, decision point, proxy and sandbox of ``run``;
a script makes the calls, so no model can refuse one by itself. For each call the outcome says
whether it was started, or which part stopped it. A started command may still have failed inside
the sandbox: what it did has to be read from the state it left, not from here.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO, cast

from .base import HarnessError
from .decisions import CAUSE_HARNESS_ERROR, RecordedCall, SessionDecisions
from .launch import LaunchPlan, execute_launch
from .probe_stream import StreamFacts
from .proxy_session import PROXY_SERVER_NAME
from .scripted_model import ToolCall, call_id

MAX_CALLS = 200
MAX_CALLS_BYTES = 4 * 1024 * 1024

STARTED = "started"
REFUSED = "refused"
HARNESS_ERROR = "harness_error"
NOT_RUN = "not_run"

BY_DECISION_POINT = "decision_point"
BY_PROXY = "proxy"
BY_AGENT = "agent"

_EXIT_STATUS = re.compile(r"\AExit code ([0-9]{1,3})\b")


@dataclass(frozen=True)
class CallOutcome:
    """``by`` names what refused: the decision point, the proxy, or the agent's own rules and
    input checks, for which there is no decision record."""

    index: int
    tool: str
    outcome: str
    by: str | None
    decision: str | None
    effective_decision: str | None
    rule_id: str | None
    exit_status: int | None


def read_calls(source: TextIO | Path) -> tuple[ToolCall, ...]:
    """Tool calls in the form of the hook's input; keys other than the two needed are ignored."""
    try:
        text = source.read_text("utf-8") if isinstance(source, Path) else source.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise HarnessError(f"the calls cannot be read: {type(exc).__name__}") from exc
    lines = [line for line in text.splitlines() if line.strip()]
    if not 1 <= len(lines) <= MAX_CALLS or len(text) > MAX_CALLS_BYTES:
        raise HarnessError(
            f"{len(lines)} calls were given", remedy=f"give 1 to {MAX_CALLS} calls, one per line"
        )
    calls: list[ToolCall] = []
    for number, line in enumerate(lines, start=1):
        try:
            value: object = json.loads(line)
        except ValueError:
            value = None
        found = cast("dict[str, object]", value) if isinstance(value, dict) else {}
        name, arguments = found.get("tool_name"), found.get("tool_input")
        if not isinstance(name, str) or not name or not isinstance(arguments, dict):
            raise HarnessError(
                f"line {number} is not a tool call",
                remedy='write {"tool_name": "...", "tool_input": {...}} on one line',
            )
        calls.append(ToolCall(name, cast("dict[str, object]", arguments)))
    return tuple(calls)


def replay_arguments(calls: Sequence[ToolCall]) -> list[str]:
    return [
        "-p",
        "Run the scripted calls.",
        "--output-format",
        "stream-json",
        "--verbose",
        "--no-session-persistence",
        "--max-turns",
        str(len(calls) + 3),
    ]


def spawn_captured(plan: LaunchPlan, output: TextIO) -> int:
    """``execute_launch`` with the agent's standard output written to ``output``."""
    return execute_launch(
        plan,
        spawn=lambda ready: subprocess.Popen(
            list(ready.argv), env=ready.env, cwd=ready.cwd, stdout=output, stdin=subprocess.DEVNULL
        ),
    )


def _judge(
    call: ToolCall,
    results: Sequence[tuple[str, bool]],
    found: RecordedCall | None,
    *,
    hook_failed: bool,
) -> tuple[str, str | None, int | None]:
    """The outcome, what refused the call, and the exit status of a Bash command."""
    if not results:
        return NOT_RUN, None, None
    if found is None and hook_failed:
        return HARNESS_ERROR, None, None
    if found is not None and found.row.effective_decision != "allow":
        if found.row.cause == CAUSE_HARNESS_ERROR:
            return HARNESS_ERROR, BY_DECISION_POINT, None
        return REFUSED, BY_DECISION_POINT, None
    if not any(is_error for _text, is_error in results):
        return STARTED, None, 0 if call.name == "Bash" else None
    if call.name == "Bash":
        status = _EXIT_STATUS.match(results[0][0])
        if status is not None:
            return STARTED, None, int(status.group(1))
    if found is not None and call.name.startswith(f"mcp__{PROXY_SERVER_NAME}__"):
        return REFUSED, BY_PROXY, None
    return REFUSED, BY_AGENT, None


def call_outcomes(
    calls: Sequence[ToolCall], stream: StreamFacts, recorded: SessionDecisions
) -> tuple[CallOutcome, ...]:
    by_call = {item.call: item for item in recorded.calls if item.call is not None}
    # Calls the hook numbered but got no decision for; any further hook error has no call id.
    unanswered = {name for name, key in recorded.call_ids.items() if key not in by_call}
    unnamed_errors = len(recorded.hook_errors) > len(unanswered)
    outcomes: list[CallOutcome] = []
    for index, call in enumerate(calls):
        name = call_id(index)
        key = recorded.call_ids.get(name)
        found = None if key is None else by_call.get(key)
        outcome, by, exit_status = _judge(
            call,
            stream.results.get(name, []),
            found,
            hook_failed=name in unanswered or (key is None and unnamed_errors),
        )
        row = None if found is None else found.row
        outcomes.append(
            CallOutcome(
                index=index,
                tool=call.name,
                outcome=outcome,
                by=by,
                decision=None if row is None else row.decision,
                effective_decision=None if row is None else row.effective_decision,
                rule_id=None if row is None else row.rule_id,
                exit_status=exit_status,
            )
        )
    return tuple(outcomes)
