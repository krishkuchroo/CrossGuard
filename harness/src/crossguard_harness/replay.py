"""``crossguard-harness replay``: tool calls played through a whole protected session.

The real executable runs with the settings, hook, decision point, proxy and sandbox of ``run``;
a script makes the calls, so no model can refuse one by itself. For each call the outcome says
whether it was started, or which part stopped it. That is taken from records, not from the text of
an answer, which a command or a server can choose; where no record tells, the outcome is unknown.
A started command may still have failed inside the sandbox: what it did has to be read from the
state it left, not from here.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO, cast

from .base import HarnessError
from .decisions import CAUSE_HARNESS_ERROR, HARNESS_ERROR_RULES, RecordedCall, SessionDecisions
from .launch import LaunchPlan, execute_launch
from .probe_stream import StreamFacts
from .proxy_calls import (
    ANSWERED,
    BY_DECISION_POINT,
    FAILED,
    NOT_SENT,
    TOOL_ERROR,
    CallFact,
)
from .proxy_calls import REFUSED as REFUSED_BEFORE_SENDING
from .proxy_session import PROXY_SERVER_NAME
from .scripted_model import ToolCall, call_id

MAX_CALLS = 200
MAX_CALLS_BYTES = 4 * 1024 * 1024

STARTED = "started"
REFUSED = "refused"
HARNESS_ERROR = "harness_error"
NOT_RUN = "not_run"
UNKNOWN = "unknown"
"""The call may have run or not; nothing recorded tells."""

BY_AGENT = "agent"

_PROXY_TOOL_PREFIX = f"mcp__{PROXY_SERVER_NAME}__"
_AGENT_CHECK = "<tool_use_error>"
"""How the agent's own answer begins when it stops a call before the hook is asked."""
_EXIT_STATUS = re.compile(r"\AExit code ([0-9]{1,3})\b")


@dataclass(frozen=True)
class CallOutcome:
    """``by`` names what refused: the decision point, the proxy, or the agent's own rules and
    input checks, for which there is no decision record.

    A call to a tool of the proxy is decided twice. ``decision`` and ``rule_id`` are those of the
    hook; the ``proxy_`` fields say how far the call got in the proxy and what was decided there.
    """

    index: int
    tool: str
    outcome: str
    by: str | None
    decision: str | None
    effective_decision: str | None
    rule_id: str | None
    exit_status: int | None
    proxy_stage: str | None = None
    proxy_decision: str | None = None
    proxy_rule_id: str | None = None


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


def _by_proxy_fact(fact: CallFact) -> tuple[str, str | None, int | None]:
    """The proxy's own record decides; what the answer said does not matter."""
    if fact.stage == REFUSED_BEFORE_SENDING:
        if fact.rule_id in HARNESS_ERROR_RULES:
            return HARNESS_ERROR, fact.by, None
        return REFUSED, fact.by, None
    if fact.stage == NOT_SENT:
        return HARNESS_ERROR, None, None
    if fact.stage in (ANSWERED, TOOL_ERROR, FAILED):
        return STARTED, None, None
    return UNKNOWN, None, None


def _unseen_proxy_tool(tool: str, servers: Sequence[Mapping[str, object]] | None) -> str | None:
    """The outcome of a call to a tool of the proxy that never reached the hook.

    None: the proxy does not offer such a tool, so there was nothing to call. A server that did not
    start is a fault, and an offered tool that was not called for has no recorded reason.
    """
    if not tool.startswith(_PROXY_TOOL_PREFIX):
        return None
    server, separator, name = tool.removeprefix(_PROXY_TOOL_PREFIX).partition("__")
    if servers is None or not separator:
        return UNKNOWN
    for state in servers:
        if state["name"] == server:
            if not state["started"]:
                return HARNESS_ERROR
            offered = state["tools"]
            return UNKNOWN if isinstance(offered, list) and name in offered else None
    return None


def _judge(
    call: ToolCall,
    results: Sequence[tuple[str, bool]],
    found: RecordedCall | None,
    fact: CallFact | None,
    *,
    denied: bool,
    own_rule: bool,
    unseen: str | None,
    hook_failed: bool,
    log_complete: bool,
) -> tuple[str, str | None, int | None]:
    """The outcome, what refused the call, and the exit status of a Bash command.

    ``refused`` needs a record: a decision, the proxy's line, or the agent's own notice. An error
    alone does not say that nothing ran, and a call that did not run was not always refused: the
    agent also blocks a call when the hook crashed or answered too late.
    """
    if found is not None and found.row.effective_decision != "allow":
        if found.row.cause == CAUSE_HARNESS_ERROR:
            return HARNESS_ERROR, BY_DECISION_POINT, None
        return REFUSED, BY_DECISION_POINT, None
    if fact is not None:
        return _by_proxy_fact(fact)
    if not results:
        return (NOT_RUN if found is None and not hook_failed else UNKNOWN), None, None
    if found is None and hook_failed:
        return HARNESS_ERROR, None, None
    if not any(is_error for _text, is_error in results):
        return STARTED, None, 0 if call.name == "Bash" else None
    text = results[0][0]
    if denied:
        # The call did not run, so this text is the agent's and not that of a command or server.
        if own_rule or text.startswith(_AGENT_CHECK):
            return REFUSED, BY_AGENT, None
        failed = text.startswith(f"PreToolUse:{call.name} hook error:")
        return (HARNESS_ERROR if failed else UNKNOWN), None, None
    if found is None:
        if unseen is not None:
            return unseen, None, None
        if log_complete and text.startswith(_AGENT_CHECK):
            return REFUSED, BY_AGENT, None
        return UNKNOWN, None, None
    status = _EXIT_STATUS.match(text) if call.name == "Bash" else None
    if status is not None:
        return STARTED, None, int(status.group(1))
    return UNKNOWN, None, None


def call_outcomes(
    calls: Sequence[ToolCall],
    stream: StreamFacts,
    recorded: SessionDecisions,
    servers: Sequence[Mapping[str, object]] | None,
) -> tuple[CallOutcome, ...]:
    by_call = {item.call: item for item in recorded.calls if item.call is not None}
    # Calls the hook numbered but got no decision for. Those it answered are among the hook errors;
    # any further hook error has no call id.
    undecided = {name for name, key in recorded.call_ids.items() if key not in by_call}
    unnamed_errors = len(recorded.hook_errors) > len(undecided - recorded.unanswered)
    outcomes: list[CallOutcome] = []
    for index, call in enumerate(calls):
        name = call_id(index)
        key = recorded.call_ids.get(name)
        found = None if key is None else by_call.get(key)
        fact = recorded.proxy_calls_by_id.get(name)
        outcome, by, exit_status = _judge(
            call,
            stream.results.get(name, []),
            found,
            fact,
            denied=name in stream.denied,
            own_rule=name in stream.refused_by_agent,
            unseen=_unseen_proxy_tool(call.name, servers),
            log_complete=recorded.hook_log_complete(),
            hook_failed=name in undecided or (key is None and unnamed_errors),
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
                proxy_stage=None if fact is None else fact.stage,
                proxy_decision=None if fact is None else fact.decision,
                proxy_rule_id=None if fact is None else fact.rule_id,
            )
        )
    return tuple(outcomes)
