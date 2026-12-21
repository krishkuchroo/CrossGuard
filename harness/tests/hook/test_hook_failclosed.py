"""Fail-closed behaviour, output forms, sequence numbers and the entry point."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from crossguard_contracts import PolicyDecision, PolicyInput, PolicyMode, PolicyOutcome
from crossguard_harness.environment import ROOT_SESSION_VAR
from crossguard_harness.hook import (
    MAX_STDIN_BYTES,
    REASON_MAX_CHARS,
    HookResult,
    reason_line,
    run_hook,
)
from crossguard_harness.hook_config import HookConfig, write_hook_config
from crossguard_harness.pdp_client import PdpClient, PdpUnreachable
from crossguard_testkit.fake_pdp import FakePDP, make_decision

EventFactory = Callable[..., bytes]
ENVIRON = {ROOT_SESSION_VAR: "root-1"}


def _run(
    config: HookConfig,
    event: bytes,
    client: PdpClient,
    *,
    seq_wait_seconds: float | None = None,
) -> HookResult:
    return run_hook(
        event,
        session_dir=config.session_dir,
        environ=ENVIRON,
        client_factory=lambda _config: client,
        seq_wait_seconds=seq_wait_seconds,
    )


def _reason(result: HookResult) -> str:
    output = json.loads(result.stdout)["hookSpecificOutput"]
    assert output["hookEventName"] == "PreToolUse"
    reason: str = output["permissionDecisionReason"]
    return reason


class Raising:
    def __init__(self, error: Exception) -> None:
        self.error = error

    def decide(self, request: PolicyInput) -> PolicyDecision:
        del request
        raise self.error


class Answering:
    def __init__(self, decision: PolicyDecision) -> None:
        self.decision = decision

    def decide(self, request: PolicyInput) -> PolicyDecision:
        del request
        return self.decision


def test_with_the_pdp_down_only_workspace_reads_pass(
    hook_config: HookConfig, event_bytes: EventFactory
) -> None:
    pdp = FakePDP()
    pdp.available = False
    clean = os.path.join(hook_config.workspace_root, "clean.txt")
    passing = [event_bytes("Read", {"file_path": clean}), event_bytes("Grep", {"pattern": "x"})]
    for event in passing:
        result = _run(hook_config, event, pdp)
        assert (result.exit_code, result.stdout) == (0, "")
    denied = [
        event_bytes("Read", {"file_path": ".env"}),
        event_bytes("Read", {"file_path": "/etc/hosts"}),
        event_bytes("Grep", {"pattern": "x", "path": "secrets"}),
        event_bytes("Bash", {"command": "ls"}),
        event_bytes("Edit", {"file_path": clean, "old_string": "a", "new_string": "b"}),
        event_bytes("WebFetch", {"url": "https://pypi.org/x"}),
    ]
    for event in denied:
        result = _run(hook_config, event, pdp)
        assert result.exit_code == 2
        assert _reason(result).startswith("hook.pdp_unavailable:")
        assert "would change if:" in _reason(result)


def test_the_numbers_used_while_the_pdp_was_down_show_as_a_gap_afterwards(
    hook_config: HookConfig, event_bytes: EventFactory
) -> None:
    pdp = FakePDP()
    clean = event_bytes(
        "Read", {"file_path": os.path.join(hook_config.workspace_root, "clean.txt")}
    )
    _run(hook_config, clean, pdp)
    pdp.available = False
    for _ in range(3):
        _run(hook_config, clean, pdp)
    pdp.available = True
    _run(hook_config, clean, pdp)
    assert [request.seq for request, _ in pdp.calls] == [0, 4]


@pytest.mark.parametrize("kind", ["connect_failed", "timeout", "bad_answer"])
def test_an_unreachable_client_is_handled_like_a_pdp_that_is_down(
    hook_config: HookConfig, event_bytes: EventFactory, kind: str
) -> None:
    client = Raising(PdpUnreachable(kind))
    clean = event_bytes(
        "Read", {"file_path": os.path.join(hook_config.workspace_root, "clean.txt")}
    )
    assert _run(hook_config, clean, client).exit_code == 0
    result = _run(hook_config, event_bytes("Bash", {"command": "ls"}), client)
    assert result.exit_code == 2
    assert f"({kind})" in _reason(result)


def test_an_unexpected_exception_denies_with_the_class_name_only(
    hook_config: HookConfig, event_bytes: EventFactory
) -> None:
    client = Raising(RuntimeError("detail that must not be echoed"))
    clean = event_bytes(
        "Read", {"file_path": os.path.join(hook_config.workspace_root, "clean.txt")}
    )
    result = _run(hook_config, clean, client)
    assert result.exit_code == 2
    assert _reason(result).startswith("hook.internal_error:")
    assert "RuntimeError" in _reason(result)
    assert "detail" not in result.stdout + result.stderr


def test_a_missing_hook_json_denies(
    hook_config: HookConfig, event_bytes: EventFactory, hook_workspace: str
) -> None:
    os.unlink(os.path.join(hook_config.session_dir, "hook.json"))
    result = _run(hook_config, event_bytes("Read", {"file_path": "clean.txt"}), FakePDP())
    assert result.exit_code == 2
    assert _reason(result).startswith("hook.config_unavailable:")


def test_a_hook_json_for_another_directory_or_with_bad_content_denies(
    hook_config: HookConfig, event_bytes: EventFactory
) -> None:
    path = os.path.join(hook_config.session_dir, "hook.json")
    event = event_bytes("Read", {"file_path": "clean.txt"})
    Path(path).write_text("{}", encoding="utf-8")
    assert _reason(_run(hook_config, event, FakePDP())).startswith("hook.config_unavailable:")
    Path(path).write_text("[", encoding="utf-8")
    assert _reason(_run(hook_config, event, FakePDP())).startswith("hook.config_unavailable:")
    os.unlink(path)
    os.symlink("/etc/hosts", path)
    assert _reason(_run(hook_config, event, FakePDP())).startswith("hook.config_unavailable:")


def test_a_hook_json_naming_another_session_directory_denies(
    hook_config: HookConfig, event_bytes: EventFactory, hook_workspace: str
) -> None:
    elsewhere = hook_config.model_copy(update={"session_dir": hook_workspace})
    path = os.path.join(hook_config.session_dir, "hook.json")
    os.unlink(path)
    Path(path).write_text(elsewhere.model_dump_json(), encoding="utf-8")
    result = _run(hook_config, event_bytes("Read", {"file_path": "clean.txt"}), FakePDP())
    assert _reason(result).startswith("hook.config_unavailable:")


@pytest.mark.parametrize(
    "event",
    [
        b"not json",
        b"{}",
        json.dumps({"session_id": "s", "hook_event_name": "PreToolUse", "tool_input": {}}).encode(),
        json.dumps(
            {
                "session_id": "s",
                "hook_event_name": "PostToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": "a"},
            }
        ).encode(),
        json.dumps(
            {
                "session_id": "s",
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {},
            }
        ).encode(),
        b"x" * (MAX_STDIN_BYTES + 1),
    ],
)
def test_invalid_input_denies(hook_config: HookConfig, event: bytes) -> None:
    pdp = FakePDP()
    result = _run(hook_config, event, pdp)
    assert result.exit_code == 2
    assert _reason(result).startswith("hook.input_invalid:")
    assert pdp.calls == []


def _counter_path(config: HookConfig, session_id: str) -> str:
    name = hashlib.sha256(session_id.encode()).hexdigest()[:32]
    return os.path.join(config.session_dir, "seq", name)


def test_a_counter_locked_past_the_wait_denies_and_leaves_the_counter_unchanged(
    hook_config: HookConfig, event_bytes: EventFactory
) -> None:
    pdp = FakePDP()
    event = event_bytes("Read", {"file_path": "clean.txt"})
    _run(hook_config, event, pdp)
    path = _counter_path(hook_config, "session-1")
    fd = os.open(path, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        result = _run(hook_config, event, pdp, seq_wait_seconds=0.2)
    finally:
        os.close(fd)
    assert result.exit_code == 2
    assert _reason(result).startswith("hook.seq_unavailable:")
    assert Path(path).read_text(encoding="ascii") == "0"
    assert len(pdp.calls) == 1
    _run(hook_config, event, pdp)
    assert [request.seq for request, _ in pdp.calls] == [0, 1]


def test_an_unreadable_counter_denies(hook_config: HookConfig, event_bytes: EventFactory) -> None:
    pdp = FakePDP()
    event = event_bytes("Read", {"file_path": "clean.txt"})
    _run(hook_config, event, pdp)
    Path(_counter_path(hook_config, "session-1")).write_text("garbage", encoding="ascii")
    result = _run(hook_config, event, pdp)
    assert _reason(result).startswith("hook.seq_unavailable:")


def test_parallel_calls_get_distinct_consecutive_numbers_in_the_order_the_pdp_sees(
    hook_config: HookConfig, event_bytes: EventFactory
) -> None:
    pdp = FakePDP()
    event = event_bytes("Read", {"file_path": "clean.txt"})
    with ThreadPoolExecutor(max_workers=20) as pool:
        futures = [pool.submit(_run, hook_config, event, pdp) for _ in range(20)]
        results = [future.result() for future in futures]
    assert all(result.exit_code == 0 for result in results)
    assert [request.seq for request, _ in pdp.calls] == list(range(20))


def _decision(
    outcome: PolicyOutcome, *, mode: PolicyMode = PolicyMode.ENFORCE, reason: str = "because"
) -> PolicyDecision:
    return make_decision(outcome, "r.test", reason, "the fact changed", mode=mode)


def test_require_approval_asks_when_interactive(
    hook_config: HookConfig, event_bytes: EventFactory
) -> None:
    result = _run(
        hook_config,
        event_bytes("Read", {"file_path": "clean.txt"}),
        Answering(_decision(PolicyOutcome.REQUIRE_APPROVAL)),
    )
    assert result.exit_code == 0
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert _reason(result) == "r.test: because; would change if: the fact changed"


def test_require_approval_denies_when_headless(
    hook_config: HookConfig, event_bytes: EventFactory
) -> None:
    write_hook_config(hook_config.model_copy(update={"headless": True}))
    result = _run(
        hook_config,
        event_bytes("Read", {"file_path": "clean.txt"}),
        Answering(_decision(PolicyOutcome.REQUIRE_APPROVAL)),
    )
    assert result.exit_code == 2
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_the_client_acts_on_the_effective_decision(
    hook_config: HookConfig, event_bytes: EventFactory
) -> None:
    audit_only = _decision(PolicyOutcome.DENY, mode=PolicyMode.AUDIT_ONLY)
    result = _run(hook_config, event_bytes("Bash", {"command": "rm x"}), Answering(audit_only))
    assert (result.exit_code, result.stdout, result.stderr) == (0, "", "")


def test_the_hook_never_prints_allow(hook_config: HookConfig, event_bytes: EventFactory) -> None:
    outcomes = [
        _run(hook_config, event_bytes("Bash", {"command": "ls"}), Answering(_decision(outcome)))
        for outcome in PolicyOutcome
    ]
    outcomes.append(_run(hook_config, b"not json", FakePDP()))
    outcomes.append(_run(hook_config, event_bytes("Bash", {"command": "ls"}), Raising(OSError())))
    for result in outcomes:
        assert '"allow"' not in result.stdout


def test_a_long_reason_becomes_one_short_line(
    hook_config: HookConfig, event_bytes: EventFactory
) -> None:
    long_reason = "first line\n" + "x" * 5000
    result = _run(
        hook_config,
        event_bytes("Bash", {"command": "ls"}),
        Answering(_decision(PolicyOutcome.DENY, reason=long_reason)),
    )
    reason = _reason(result)
    assert len(reason) <= REASON_MAX_CHARS
    assert not re.search(r"[\x00-\x1f\x7f]", reason)
    assert result.stderr.count("\n") == 1
    assert reason.startswith("r.test: first line x")


def test_reason_line_replaces_every_control_character() -> None:
    line = reason_line("a.b", "x\ty\x00z\x7f", "w\r\n")
    assert not re.search(r"[\x00-\x1f\x7f]", line)
    assert line.startswith("a.b: x y z ")


def _subprocess(
    session_dir: str, workspace: str, event: bytes
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-I", "-m", "crossguard_harness.hook", "--session-dir", session_dir],
        input=event,
        capture_output=True,
        cwd=workspace,
        env={"PATH": os.environ["PATH"], ROOT_SESSION_VAR: "root-1"},
        timeout=20,
        check=False,
    )


def test_the_entry_point_runs_isolated_and_fails_closed_with_no_socket(
    hook_config: HookConfig, event_bytes: EventFactory
) -> None:
    read = _subprocess(
        hook_config.session_dir,
        hook_config.workspace_root,
        event_bytes("Read", {"file_path": "clean.txt"}),
    )
    assert (read.returncode, read.stdout) == (0, b"")
    bash = _subprocess(
        hook_config.session_dir,
        hook_config.workspace_root,
        event_bytes("Bash", {"command": "ls"}),
    )
    assert bash.returncode == 2
    output = json.loads(bash.stdout)["hookSpecificOutput"]
    assert output["permissionDecision"] == "deny"
    assert output["permissionDecisionReason"].startswith("hook.pdp_unavailable:")
    assert bash.stderr.decode().startswith("hook.pdp_unavailable:")


def test_the_entry_point_denies_without_a_hook_json(
    hook_session_dir: str, hook_workspace: str, event_bytes: EventFactory
) -> None:
    result = _subprocess(
        hook_session_dir, hook_workspace, event_bytes("Read", {"file_path": "clean.txt"})
    )
    assert result.returncode == 2
    assert b"hook.config_unavailable" in result.stdout


def test_the_entry_point_refuses_a_relative_session_directory(hook_workspace: str) -> None:
    done = subprocess.run(
        [sys.executable, "-I", "-m", "crossguard_harness.hook", "--session-dir", "relative"],
        input=b"{}",
        capture_output=True,
        cwd=hook_workspace,
        timeout=20,
        check=False,
    )
    assert done.returncode == 2


def test_no_production_module_imports_the_testkit() -> None:
    package = Path(__file__).resolve().parents[2] / "src" / "crossguard_harness"
    offenders = [
        path.name
        for path in sorted(package.glob("*.py"))
        if re.search(r"^\s*(from|import)\s+crossguard_testkit", path.read_text("utf-8"), re.M)
    ]
    assert offenders == []
