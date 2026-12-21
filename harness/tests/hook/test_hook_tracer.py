"""Tracer: one Read event from stdin to a FakePDP decision to hook output."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from crossguard_contracts import PolicyDecision, PolicyInput
from crossguard_harness.environment import ROOT_SESSION_VAR
from crossguard_harness.hook import HookResult, run_hook
from crossguard_harness.hook_config import HookConfig, write_hook_config
from crossguard_harness.hook_input import args_digest
from crossguard_testkit.fake_pdp import FakePDP, deny_tool


class _Client:
    def __init__(self, pdp: FakePDP) -> None:
        self.pdp = pdp

    def decide(self, request: PolicyInput) -> PolicyDecision:
        return self.pdp.decide(request)


@pytest.fixture
def session_dir() -> Iterator[str]:
    path = os.path.realpath(tempfile.mkdtemp(prefix="cgs-", dir="/tmp"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def workspace(real_tmp: Path) -> str:
    root = real_tmp / "work"
    root.mkdir()
    (root / "notes.txt").write_text("hello", encoding="utf-8")
    return str(root)


@pytest.fixture
def configured(session_dir: str, workspace: str) -> HookConfig:
    config = HookConfig(
        config_version=1,
        session_dir=session_dir,
        workspace_root=workspace,
        profile="default",
        manifest_digest="a" * 64,
        socket_path=os.path.join(session_dir, "pdp.sock"),
        headless=False,
    )
    write_hook_config(config)
    return config


def _read_event(path: str) -> bytes:
    return json.dumps(
        {
            "session_id": "s-1",
            "cwd": os.path.dirname(path),
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": {"file_path": path},
        }
    ).encode()


def _run(config: HookConfig, pdp: FakePDP, event: bytes) -> HookResult:
    return run_hook(
        event,
        session_dir=config.session_dir,
        environ={ROOT_SESSION_VAR: "root-1"},
        client_factory=lambda _config: _Client(pdp),
    )


def test_a_denied_read_prints_deny_json_and_exits_2(configured: HookConfig) -> None:
    path = os.path.join(configured.workspace_root, "notes.txt")
    result = _run(configured, FakePDP([deny_tool("Read")]), _read_event(path))
    assert result.exit_code == 2
    output = json.loads(result.stdout)["hookSpecificOutput"]
    assert output["hookEventName"] == "PreToolUse"
    assert output["permissionDecision"] == "deny"
    assert output["permissionDecisionReason"].startswith(
        "fake.deny_tool: Read is denied; would change if: never"
    )


def test_an_allowed_read_prints_nothing_and_exits_0(configured: HookConfig) -> None:
    path = os.path.join(configured.workspace_root, "notes.txt")
    result = _run(configured, FakePDP(), _read_event(path))
    assert (result.exit_code, result.stdout) == (0, "")


def test_the_pdp_is_asked_with_the_normalised_call(configured: HookConfig) -> None:
    path = os.path.join(configured.workspace_root, "notes.txt")
    pdp = FakePDP()
    _run(configured, pdp, _read_event(path))
    request = pdp.calls[0][0]
    assert request.seq == 0
    assert request.args.paths == [path]
    assert request.args_digest == args_digest({"file_path": path})
    assert request.agent_id == "main"
    assert request.root_session == "root-1"
    assert request.profile == "default"


def test_each_call_takes_the_next_sequence_number(configured: HookConfig) -> None:
    path = os.path.join(configured.workspace_root, "notes.txt")
    pdp = FakePDP()
    for _ in range(3):
        _run(configured, pdp, _read_event(path))
    assert [request.seq for request, _ in pdp.calls] == [0, 1, 2]
