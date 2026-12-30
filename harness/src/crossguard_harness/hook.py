"""The ``PreToolUse`` hook client: ask the policy decision point, print what the coding agent reads.

Run as ``python -I -m crossguard_harness.hook --session-dir <abs>``. The event arrives on
standard input; everything else comes from ``hook.json`` in the session directory. The hook
never prints ``allow``: on an allowed call it prints nothing and exits 0, so the session's own
permission rules still apply (D-10).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace

from crossguard_contracts import ArgLabel, PolicyDecision, PolicyOutcome

from .environment import ROOT_SESSION_VAR
from .hook_config import HookConfig, HookConfigError, read_hook_config
from .hook_input import HookInput, Normalised, build_policy_input, normalise, parse_hook_input
from .hook_seq import SequenceCounter, SeqUnavailable
from .paths import append_private_line
from .pdp_client import PdpClient, PdpUnreachable, SocketPdpClient

RULE_CONFIG_UNAVAILABLE = "hook.config_unavailable"
RULE_INPUT_INVALID = "hook.input_invalid"
RULE_PDP_UNAVAILABLE = "hook.pdp_unavailable"
RULE_SEQ_UNAVAILABLE = "hook.seq_unavailable"
RULE_INTERNAL_ERROR = "hook.internal_error"
REASON_MAX_CHARS = 1000
MAX_STDIN_BYTES = 16 * 1024 * 1024
HOOK_ERRORS_NAME = "hook-errors.jsonl"
HOOK_CALLS_NAME = "hook-calls.jsonl"
FAIL_CLOSED_READ_TOOLS = frozenset({"Read", "Grep", "Glob"})

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class HookResult:
    exit_code: int
    stdout: str
    stderr: str
    failure: str | None = None
    """The rule id when the hook could not get a decision; such an answer is no policy decision."""
    call: Mapping[str, object] | None = None
    """What ``note_call`` wrote for this call, to be written again once the answer is out."""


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


LONG_COMMAND_LINES = 15
LONG_COMMAND_CHARS = 1000


def size_note(event: HookInput) -> str:
    """For a question about a command that the agent's screen may show in part only."""
    command = event.tool_input.get("command")
    if not isinstance(command, str):
        return ""
    lines = len(command.splitlines())
    if lines <= LONG_COMMAND_LINES and len(command) <= LONG_COMMAND_CHARS:
        return ""
    return (
        f"NOTE: the command has {lines} lines and {len(command)} characters, and the screen may "
        "not show all of it. "
    )


def result_for(decision: PolicyDecision, *, headless: bool, note: str = "") -> HookResult:
    """Act on ``effective_decision`` only. ``note`` goes before the reason of a question."""
    outcome = decision.effective_decision
    if outcome is PolicyOutcome.ALLOW:
        return allow_result()
    line = reason_line(decision.rule_id, decision.reason, decision.would_change_if)
    if outcome is PolicyOutcome.REQUIRE_APPROVAL and not headless:
        return ask_result((note + line)[:REASON_MAX_CHARS])
    return deny_result(line)


def _failure(rule_id: str, reason: str, would_change_if: str) -> HookResult:
    result = deny_result(reason_line(rule_id, reason, would_change_if))
    return replace(result, failure=rule_id)


def _internal_failure(error: Exception) -> HookResult:
    return _failure(
        RULE_INTERNAL_ERROR,
        f"the hook failed ({type(error).__name__})",
        "the hook runs without error",
    )


def fail_closed(event: HookInput, normalised: Normalised, kind: str) -> HookResult:
    """No usable answer: only reads of workspace files that match no secret path pass (D-09)."""
    blocked = {ArgLabel.SECRET_PATH, ArgLabel.OUTSIDE_WORKSPACE}
    if event.tool_name in FAIL_CLOSED_READ_TOOLS and not blocked & normalised.labels:
        return replace(allow_result(), failure=RULE_PDP_UNAVAILABLE)
    return _failure(
        RULE_PDP_UNAVAILABLE,
        f"the policy decision point did not answer ({kind})",
        "the policy decision point answers; until then only reads of workspace files are allowed",
    )


def _unreachable_kind(error: Exception) -> str:
    if isinstance(error, PdpUnreachable):
        return error.kind
    return "bad_answer" if isinstance(error, ValueError) else "unreachable"


def run_hook(
    stdin: bytes,
    *,
    session_dir: str,
    environ: Mapping[str, str],
    client_factory: Callable[[HookConfig], PdpClient],
    seq_wait_seconds: float | None = None,
) -> HookResult:
    """Decide one call. Every failure is a deny, except a workspace read when the PDP is down."""
    try:
        return _run_hook(
            stdin,
            session_dir=session_dir,
            environ=environ,
            client_factory=client_factory,
            seq_wait_seconds=seq_wait_seconds,
        )
    except Exception as error:
        return _internal_failure(error)


def _run_hook(
    stdin: bytes,
    *,
    session_dir: str,
    environ: Mapping[str, str],
    client_factory: Callable[[HookConfig], PdpClient],
    seq_wait_seconds: float | None,
) -> HookResult:
    try:
        config = read_hook_config(session_dir)
    except HookConfigError as error:
        return _failure(RULE_CONFIG_UNAVAILABLE, error.message, "hook.json is readable")
    try:
        if len(stdin) > MAX_STDIN_BYTES:
            raise ValueError("input too large")
        event = parse_hook_input(stdin)
        normalised = normalise(event, config)
    except ValueError:
        return _failure(
            RULE_INPUT_INVALID,
            "the hook input is not a tool call this hook can read",
            "the input is a PreToolUse event with the arguments its tool needs",
        )
    wait = {} if seq_wait_seconds is None else {"wait_seconds": seq_wait_seconds}
    try:
        with SequenceCounter(session_dir).reserve(event.session_id, **wait) as seq:
            call = note_call(session_dir, event, seq)
            try:
                result = _ask(event, normalised, config, environ, client_factory, seq)
            except Exception as error:
                result = _internal_failure(error)
            return replace(result, call=call)
    except SeqUnavailable:
        return _failure(
            RULE_SEQ_UNAVAILABLE,
            "no sequence number could be taken",
            "the session's sequence counter can be locked and read",
        )


def _ask(
    event: HookInput,
    normalised: Normalised,
    config: HookConfig,
    environ: Mapping[str, str],
    client_factory: Callable[[HookConfig], PdpClient],
    seq: int,
) -> HookResult:
    request = build_policy_input(
        event, normalised, config, root_session=environ.get(ROOT_SESSION_VAR) or None, seq=seq
    )
    try:
        decision = client_factory(config).decide(request)
    except (OSError, ValueError) as error:
        return fail_closed(event, normalised, _unreachable_kind(error))
    return result_for(decision, headless=config.headless, note=size_note(event))


def note_call(session_dir: str, event: HookInput, seq: int) -> Mapping[str, object] | None:
    """Which sequence number a call got, so its decision can be found by the call's id."""
    if event.tool_use_id is None:
        return None
    call = {"seq": seq, "session_id": event.session_id, "tool_use_id": event.tool_use_id}
    append_private_line(os.path.join(session_dir, HOOK_CALLS_NAME), {**call, "answered": False})
    return call


def note_answer(session_dir: str, call: Mapping[str, object]) -> None:
    """The answer is out. Without this line the hook was stopped before it could give one.

    The agent then blocks the call, whatever was decided, because ``onFailure`` is ``block``.
    """
    append_private_line(os.path.join(session_dir, HOOK_CALLS_NAME), {**call, "answered": True})


def note_failure(session_dir: str, rule_id: str) -> None:
    """Append the rule id to ``hook-errors.jsonl``; without the file the answer still stands.

    The decision point records its own decisions. An answer the hook gave because it got none
    would leave no trace, and a refusal by a failing harness would look like a policy decision.
    """
    append_private_line(os.path.join(session_dir, HOOK_ERRORS_NAME), {"rule_id": rule_id})


def _emit(result: HookResult) -> int:
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    sys.stdout.flush()
    sys.stderr.flush()
    return result.exit_code


def main(argv: Sequence[str] | None = None) -> int:
    log_dir: str | None = None
    try:
        parser = argparse.ArgumentParser(prog="crossguard_harness.hook")
        parser.add_argument("--session-dir", required=True)
        options = parser.parse_args(argv)
        session_dir: str = options.session_dir
        if not os.path.isabs(session_dir):
            return _emit(
                _failure(
                    RULE_CONFIG_UNAVAILABLE,
                    "the session directory is not an absolute path",
                    "--session-dir is absolute",
                )
            )
        log_dir = session_dir
        data = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
        result = run_hook(
            data,
            session_dir=session_dir,
            environ=os.environ,
            client_factory=lambda config: SocketPdpClient(config.socket_path),
        )
        if result.failure is not None:
            note_failure(session_dir, result.failure)
        exit_code = _emit(result)
        if result.call is not None:
            note_answer(session_dir, result.call)
        return exit_code
    except Exception as error:
        if log_dir is not None:
            note_failure(log_dir, RULE_INTERNAL_ERROR)
        return _emit(_internal_failure(error))


if __name__ == "__main__":
    raise SystemExit(main())
