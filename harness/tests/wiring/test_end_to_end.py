"""One session with real processes: the hook subprocess, the PDP subprocess and real opa."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from crossguard_contracts import verify_stored_chain
from crossguard_harness.cli import EXIT_OK, add_arguments, run
from crossguard_harness.launch import LaunchPlan
from crossguard_harness.policy_session import HOOK_MODULE

from .conftest import MakePolicyEnv

if TYPE_CHECKING:
    from ..conftest import GitRunner, Wired, WiredFactory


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


def _scripted_run(workspace: str, *claude_args: str) -> argparse.Namespace:
    argv = ["run", "--profile", "default", "--workspace", workspace]
    if claude_args:
        argv += ["--", *claude_args]
    parser = argparse.ArgumentParser(allow_abbrev=False)
    add_arguments(parser)
    return parser.parse_args(argv)


def _init_then_commit_project(setup: Wired, workspace: str, git: GitRunner) -> None:
    Path(workspace, "pyproject.toml").write_text("[project]\n", encoding="utf-8")
    git(workspace, "add", "pyproject.toml")
    git(workspace, "commit", "-q", "-m", "project")
    parser = argparse.ArgumentParser(allow_abbrev=False)
    add_arguments(parser)
    init = parser.parse_args(["init", "--profile", "default", "--workspace", workspace])
    assert run(init, setup.deps) == EXIT_OK, setup.err.getvalue()


def _hook_in_session(
    plan: LaunchPlan, event: dict[str, object]
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", "-m", HOOK_MODULE, "--session-dir", plan.session_dir],
        input=json.dumps(event),
        cwd=plan.cwd,
        env=plan.env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


def test_run_starts_a_real_pdp_that_answers_the_hook_and_is_stopped_afterwards(
    wired: WiredFactory, git_workspace: str, git: GitRunner, opa_path: str
) -> None:
    results: list[subprocess.CompletedProcess[str]] = []

    def on_child(plan: LaunchPlan) -> None:
        event = _event("WebFetch", {"url": "https://example.com/x"}, plan.cwd)
        results.append(_hook_in_session(plan, event))

    setup = wired(real_pdp=True, on_child=on_child, child_status=0)
    _init_then_commit_project(setup, git_workspace, git)
    assert run(_scripted_run(git_workspace), setup.deps) == 0, setup.err.getvalue()

    (fetch,) = results
    assert fetch.returncode == 2
    answer = _answer(fetch.stdout)
    assert answer["decision"] == "deny"
    assert answer["reason"].startswith("deny.egress_not_allowlisted:")
    assert not os.path.exists(os.path.join(setup.spawned[0].session_dir, "pdp.sock"))


def test_a_headless_run_denies_the_protected_edit_that_an_interactive_run_asks_about(
    wired: WiredFactory, git_workspace: str, git: GitRunner, opa_path: str
) -> None:
    results: list[subprocess.CompletedProcess[str]] = []

    def on_child(plan: LaunchPlan) -> None:
        results.append(
            _hook_in_session(plan, _event("WebFetch", {"url": "https://example.com/x"}, plan.cwd))
        )
        results.append(
            _hook_in_session(plan, _event("Edit", {"file_path": "pyproject.toml"}, plan.cwd))
        )

    setup = wired(real_pdp=True, on_child=on_child, child_status=0)
    _init_then_commit_project(setup, git_workspace, git)
    assert run(_scripted_run(git_workspace, "-p", "hi"), setup.deps) == 0, setup.err.getvalue()

    fetch, edit = results
    assert fetch.returncode == 2
    assert edit.returncode == 2
    answer = _answer(edit.stdout)
    assert answer["decision"] == "deny"
    assert answer["reason"].startswith("approval.protected_file_edit_tainted:")
