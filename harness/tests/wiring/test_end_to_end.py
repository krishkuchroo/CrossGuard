"""One session with real processes: the hook subprocess, the PDP subprocess and real opa."""

from __future__ import annotations

import json
import os

from crossguard_contracts import verify_stored_chain

from .conftest import MakePolicyEnv


def _event(tool: str, tool_input: dict[str, object], cwd: str) -> dict[str, object]:
    return {
        "session_id": "s1",
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tool_input,
        "cwd": cwd,
    }


def _answer(stdout: str) -> dict[str, str]:
    output = json.loads(stdout)["hookSpecificOutput"]
    assert output["hookEventName"] == "PreToolUse"
    return {"decision": output["permissionDecision"], "reason": output["permissionDecisionReason"]}


def test_a_session_reads_denies_taints_and_then_asks(make_policy_env: MakePolicyEnv) -> None:
    env = make_policy_env()
    cwd = env.workspace

    read = env.run_hook(_event("Read", {"file_path": "security-arch.yaml"}, cwd))
    assert (read.returncode, read.stdout) == (0, "")

    secret = env.run_hook(_event("Read", {"file_path": ".env"}, cwd))
    assert secret.returncode == 2
    answer = _answer(secret.stdout)
    assert answer["decision"] == "deny"
    assert answer["reason"].startswith("deny.secret_path:")
    assert "would change if:" in answer["reason"]

    fetch = env.run_hook(_event("WebFetch", {"url": "https://example.com/x"}, cwd))
    assert fetch.returncode == 2
    answer = _answer(fetch.stdout)
    assert answer["decision"] == "deny"
    assert answer["reason"].startswith("deny.egress_not_allowlisted:")
    assert "pypi.org" in answer["reason"]
    taint = env.read_lines("taint.jsonl")
    assert any("web_fetch" in line for line in taint)

    edit = env.run_hook(_event("Edit", {"file_path": "pyproject.toml"}, cwd))
    assert edit.returncode == 0
    answer = _answer(edit.stdout)
    assert answer["decision"] == "ask"
    assert answer["reason"].startswith("approval.protected_file_edit_tainted:")

    audit = env.read_lines("audit.jsonl")
    assert len(audit) == 4
    assert verify_stored_chain(audit)

    socket_path = env.session.socket_path
    assert os.path.exists(socket_path)
    env.service.stop()
    assert not os.path.exists(socket_path)
