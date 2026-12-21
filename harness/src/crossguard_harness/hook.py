"""The ``PreToolUse`` hook client: ask the policy decision point, print what the coding agent reads.

Run as ``python -I -m crossguard_harness.hook --session-dir <abs>``. The event arrives on
standard input; everything else comes from ``hook.json`` in the session directory. The hook
never prints ``allow``: on an allowed call it prints nothing and exits 0, so the session's own
permission rules still apply (D-10).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Protocol

from crossguard_contracts import PolicyDecision, PolicyInput, PolicyOutcome

from .environment import ROOT_SESSION_VAR
from .hook_config import HookConfig, HookConfigError, read_hook_config
from .hook_input import HookInput, build_policy_input, normalise, parse_hook_input
from .hook_seq import SequenceCounter, SeqUnavailable

RULE_CONFIG_UNAVAILABLE = "hook.config_unavailable"
RULE_INPUT_INVALID = "hook.input_invalid"
RULE_PDP_UNAVAILABLE = "hook.pdp_unavailable"
RULE_SEQ_UNAVAILABLE = "hook.seq_unavailable"
RULE_INTERNAL_ERROR = "hook.internal_error"
REASON_MAX_CHARS = 1000

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class PdpClient(Protocol):
    def decide(self, request: PolicyInput) -> PolicyDecision: ...


@dataclass(frozen=True)
class HookResult:
    exit_code: int
    stdout: str
    stderr: str


def reason_line(rule_id: str, reason: str, would_change_if: str) -> str:
    """One line built from code-written fields: control characters become spaces."""
    line = f"{rule_id}: {reason}; would change if: {would_change_if}"
    return _CONTROL.sub(" ", line)[:REASON_MAX_CHARS]


def _output(permission: str, line: str) -> str:
    return json.dumps(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": permission,
                "permissionDecisionReason": line,
            }
        }
    )


def deny_result(line: str) -> HookResult:
    """Exit 2 blocks the call even if the JSON were not read."""
    return HookResult(2, _output("deny", line), line + "\n")


def ask_result(line: str) -> HookResult:
    return HookResult(0, _output("ask", line), "")


def allow_result() -> HookResult:
    return HookResult(0, "", "")


def result_for(decision: PolicyDecision, *, headless: bool) -> HookResult:
    """Act on ``effective_decision`` only."""
    outcome = decision.effective_decision
    if outcome is PolicyOutcome.ALLOW:
        return allow_result()
    line = reason_line(decision.rule_id, decision.reason, decision.would_change_if)
    if outcome is PolicyOutcome.REQUIRE_APPROVAL and not headless:
        return ask_result(line)
    return deny_result(line)


def _failure(rule_id: str, reason: str, would_change_if: str) -> HookResult:
    return deny_result(reason_line(rule_id, reason, would_change_if))


def run_hook(
    stdin: bytes,
    *,
    session_dir: str,
    environ: Mapping[str, str],
    client_factory: Callable[[HookConfig], PdpClient],
) -> HookResult:
    try:
        config = read_hook_config(session_dir)
    except HookConfigError as error:
        return _failure(RULE_CONFIG_UNAVAILABLE, error.message, "hook.json is readable")
    try:
        event: HookInput = parse_hook_input(stdin)
        normalised = normalise(event, config)
    except ValueError:
        return _failure(RULE_INPUT_INVALID, "the hook input is not a tool call", "it is")
    try:
        with SequenceCounter(session_dir).reserve(event.session_id) as seq:
            request = build_policy_input(
                event,
                normalised,
                config,
                root_session=environ.get(ROOT_SESSION_VAR) or None,
                seq=seq,
            )
            decision = client_factory(config).decide(request)
    except SeqUnavailable:
        return _failure(RULE_SEQ_UNAVAILABLE, "no sequence number could be taken", "it can")
    return result_for(decision, headless=config.headless)
