"""``run``: refusals before anything is written, then the launch plan handed to the spawn."""

from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import socket
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast

import pytest

from crossguard_contracts import Manifest, PolicyMode
from crossguard_harness import hook_after
from crossguard_harness.claude import ClaudeBinary
from crossguard_harness.cli import EXIT_OK, EXIT_REFUSED, add_arguments, run
from crossguard_harness.hook_config import read_hook_config
from crossguard_harness.install import (
    PROBE_SETTINGS_NAME,
    SOCKET_NAME,
    InstallRecord,
    install_refusals,
    read_install_record,
)
from crossguard_harness.launch import LaunchPlan
from crossguard_harness.pdp_config import read_pdp_config
from crossguard_harness.policy_bundle import bundle_version, default_policy_dir
from crossguard_harness.policy_session import hook_registration
from crossguard_harness.profile import SandboxProfile
from crossguard_harness.proxy_config import read_proxy_config
from crossguard_harness.proxy_session import proxy_registration
from crossguard_harness.settings import ClaudeSettings, closed_to_commands, render_settings
from crossguard_harness.upstream import descriptor_hash

if TYPE_CHECKING:
    from conftest import GitRunner, Wired, WiredFactory

CHILD_STATUS = 7


def _locator(
    path: str, version: tuple[int, int, int]
) -> Callable[[Mapping[str, str], str], ClaudeBinary]:
    def locate(_environ: Mapping[str, str], _workspace: str) -> ClaudeBinary:
        return ClaudeBinary(path, version)

    return locate


def _parse(*argv: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    add_arguments(parser)
    return parser.parse_args(list(argv))


def _init(wired: Wired, workspace: str) -> None:
    status = run(_parse("init", "--profile", "default", "--workspace", workspace), wired.deps)
    assert status == EXIT_OK, wired.err.getvalue()
    wired.out.seek(0)
    wired.out.truncate()
    wired.err.seek(0)
    wired.err.truncate()


def _run_args(workspace: str, *claude_args: str) -> argparse.Namespace:
    argv = ["run", "--profile", "default", "--workspace", workspace]
    if claude_args:
        argv += ["--", *claude_args]
    return _parse(*argv)


def _record(harness_home: str, workspace: str) -> InstallRecord:
    record = read_install_record(harness_home, workspace, "default")
    assert record is not None
    return record


def test_run_refuses_without_an_install_record(
    wired: WiredFactory, git_workspace: str, harness_home: str
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    status = run(_run_args(git_workspace), setup.deps)
    assert status == EXIT_REFUSED
    text = setup.err.getvalue()
    assert git_workspace in text
    assert "default" in text
    assert f"crossguard harness init --profile default --workspace {git_workspace}" in text
    assert setup.spawned == []
    assert not os.path.exists(os.path.join(harness_home, "sessions"))


def test_run_launches_through_the_spawn_and_returns_the_childs_status(
    wired: WiredFactory, git_workspace: str, isolated_home: Path
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)

    status = run(_run_args(git_workspace), setup.deps)
    assert status == CHILD_STATUS, setup.err.getvalue()

    assert len(setup.spawned) == 1
    plan = setup.spawned[0]
    argv = plan.argv
    session = plan.session_dir
    assert argv[1:3] == ("--setting-sources", "user")
    assert argv[argv.index("--settings") + 1] == os.path.join(session, "settings.json")
    assert "--strict-mcp-config" in argv
    assert argv[argv.index("--mcp-config") + 1] == os.path.join(session, "mcp.json")
    assert argv[argv.index("--tools") + 1] == "Bash,Edit,Read,Write"
    assert plan.cwd == git_workspace
    assert "GH_TOKEN" not in plan.env
    assert plan.env["CROSSGUARD_ROOT_SESSION"]

    stderr = setup.err.getvalue()
    assert "hooks and policy decision point: active" in stderr
    assert "MCP proxy: active" in stderr

    assert sorted(os.listdir(session)) == [
        "hook.json",
        "mcp.json",
        "pdp.json",
        "proxy.json",
        "settings.json",
    ]
    assert PROBE_SETTINGS_NAME not in os.listdir(session)
    assert os.stat(session).st_mode & 0o777 == 0o700
    assert not os.path.exists(os.path.join(str(isolated_home), ".claude"))


def test_run_lists_removed_variable_names_and_never_their_values(
    wired: WiredFactory, git_workspace: str, base_environ: dict[str, str]
) -> None:
    environ = {**base_environ, "GH_TOKEN": "dummy-not-a-token"}
    setup = wired(child_status=CHILD_STATUS, environ=environ)
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace), setup.deps) == CHILD_STATUS
    assert "GH_TOKEN" not in setup.spawned[0].env
    assert "GH_TOKEN" in setup.err.getvalue()
    assert "dummy-not-a-token" not in setup.err.getvalue()


def test_run_passes_the_arguments_after_the_separator_to_the_child(
    wired: WiredFactory, git_workspace: str
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace, "--model", "opus"), setup.deps) == CHILD_STATUS
    assert setup.spawned[0].argv[-2:] == ("--model", "opus")


def test_run_refuses_a_replacing_pass_through_flag_before_the_spawn(
    wired: WiredFactory, git_workspace: str, harness_home: str
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    status = run(_run_args(git_workspace, "--settings", "/tmp/other.json"), setup.deps)
    assert status == EXIT_REFUSED
    assert "--settings" in setup.err.getvalue()
    assert setup.spawned == []
    assert os.listdir(os.path.join(harness_home, "sessions")) == []


def test_run_refuses_when_the_default_branch_manifest_changed(
    wired: WiredFactory, git_workspace: str, git: GitRunner, harness_home: str
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    record = _record(harness_home, git_workspace)

    manifest = Path(git_workspace) / "security-arch.yaml"
    before = manifest.read_text(encoding="utf-8")
    after = before.replace(
        "egress_allowlist: [pypi.org, files.pythonhosted.org]", "egress_allowlist: [pypi.org]"
    )
    assert after != before
    manifest.write_text(after, encoding="utf-8")
    git(git_workspace, "commit", "-q", "-am", "narrow egress")
    git(git_workspace, "update-ref", "refs/remotes/origin/main", "HEAD")

    status = run(_run_args(git_workspace), setup.deps)
    assert status == EXIT_REFUSED
    text = setup.err.getvalue()
    assert record.sandbox_digest[:12] in text
    assert "differs from the one probed at init" in text
    assert "crossguard harness init --profile default" in text
    assert setup.spawned == []
    assert os.listdir(os.path.join(harness_home, "sessions")) == []


def test_run_ignores_an_edit_of_only_the_working_tree_manifest(
    wired: WiredFactory, git_workspace: str
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    (Path(git_workspace) / "security-arch.yaml").write_text("schema_version: '9'\n", "utf-8")
    assert run(_run_args(git_workspace), setup.deps) == CHILD_STATUS
    assert len(setup.spawned) == 1


def test_run_refuses_when_the_resolved_claude_path_changed(
    wired: WiredFactory, git_workspace: str, real_tmp: Path
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    other = real_tmp / "other-bin" / "claude"
    other.parent.mkdir()
    other.write_text("#!/bin/sh\n", encoding="utf-8")
    other.chmod(0o755)
    moved = replace(setup.deps, locate_claude=_locator(str(other), (2, 1, 353)))
    assert run(_run_args(git_workspace), moved) == EXIT_REFUSED
    text = setup.err.getvalue()
    assert "init probed" in text
    assert str(other) in text
    assert setup.spawned == []


def test_run_refuses_when_the_claude_version_changed(
    wired: WiredFactory, git_workspace: str
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    newer = replace(setup.deps, locate_claude=_locator(setup.claude.path, (2, 1, 400)))
    assert run(_run_args(git_workspace), newer) == EXIT_REFUSED
    text = setup.err.getvalue()
    assert "2.1.353" in text
    assert "2.1.400" in text
    assert setup.spawned == []


def test_run_refuses_a_version_below_the_floor(wired: WiredFactory, git_workspace: str) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    older = replace(setup.deps, locate_claude=_locator(setup.claude.path, (2, 1, 300)))
    assert run(_run_args(git_workspace), older) == EXIT_REFUSED
    assert "older than 2.1.314" in setup.err.getvalue()
    assert setup.spawned == []


def test_run_refuses_a_workspace_that_is_not_a_repository(
    wired: WiredFactory, isolated_home: Path
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    plain = isolated_home / "plain"
    plain.mkdir()
    assert run(_run_args(str(plain)), setup.deps) == EXIT_REFUSED
    assert setup.spawned == []


def test_run_without_a_launcher_is_refused(wired: WiredFactory, git_workspace: str) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    bare = replace(setup.deps, spawn=None)
    assert run(_run_args(git_workspace), bare) == EXIT_REFUSED
    assert "no launcher is configured" in setup.err.getvalue()


def test_install_refusals_name_each_mismatch_and_nothing_else(
    wired: WiredFactory, git_workspace: str, harness_home: str
) -> None:
    setup = wired()
    _init(setup, git_workspace)
    record = _record(harness_home, git_workspace)

    same = ClaudeBinary(record.claude_path, (2, 1, 353))
    assert install_refusals(record, claude=same, sandbox_digest=record.sandbox_digest) == ()

    moved = ClaudeBinary("/elsewhere/claude", (2, 1, 353))
    found = install_refusals(record, claude=moved, sandbox_digest=record.sandbox_digest)
    assert len(found) == 1
    assert record.claude_path in found[0]
    assert "/elsewhere/claude" in found[0]

    other_version = ClaudeBinary(record.claude_path, (2, 1, 354))
    found = install_refusals(record, claude=other_version, sandbox_digest=record.sandbox_digest)
    assert len(found) == 1
    assert "2.1.353" in found[0]
    assert "2.1.354" in found[0]

    digest = "0" * 64
    found = install_refusals(record, claude=same, sandbox_digest=digest)
    assert len(found) == 1
    assert record.sandbox_digest[:12] in found[0]
    assert digest[:12] in found[0]


def test_install_refusals_ignore_the_expansion_digest(
    wired: WiredFactory, git_workspace: str, harness_home: str
) -> None:
    setup = wired()
    _init(setup, git_workspace)
    record = _record(harness_home, git_workspace)
    changed = record.model_copy(update={"expansion_digest": "f" * 64})
    same = ClaudeBinary(record.claude_path, (2, 1, 353))
    assert install_refusals(changed, claude=same, sandbox_digest=record.sandbox_digest) == ()


def _kept_session(setup: Wired) -> str:
    return setup.spawned[0].session_dir


def test_run_writes_the_hook_and_pdp_files_and_registers_the_hook(
    wired: WiredFactory, git_workspace: str
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace), setup.deps) == CHILD_STATUS, setup.err.getvalue()

    plan = setup.spawned[0]
    session = _kept_session(setup)
    settings = json.loads(Path(session, "settings.json").read_text(encoding="utf-8"))
    assert settings["hooks"] == hook_registration(setup.deps.python, session)
    entry = settings["hooks"]["PreToolUse"][0]
    assert entry["matcher"] == "*"
    assert entry["hooks"][0]["onFailure"] == "block"
    assert entry["hooks"][0]["timeout"] == 10

    pdp = read_pdp_config(session)
    assert pdp.root_session == plan.env["CROSSGUARD_ROOT_SESSION"]
    assert pdp.policy_bundle_version == bundle_version(default_policy_dir())
    assert pdp.mode is PolicyMode.ENFORCE
    assert pdp.headless is False
    assert read_hook_config(session).socket_path == os.path.join(session, "pdp.sock")
    assert os.stat(os.path.join(session, "pdp.json")).st_mode & 0o777 == 0o600


def test_run_prints_the_hooks_layer_with_mode_and_headless(
    wired: WiredFactory, git_workspace: str
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace), setup.deps) == CHILD_STATUS
    line = next(
        line
        for line in setup.err.getvalue().splitlines()
        if "layer hooks and policy decision point" in line
    )
    assert "active" in line
    assert "mode enforce" in line
    assert "interactive" in line
    assert bundle_version(default_policy_dir()) in line


def test_audit_only_is_fixed_in_pdp_json_and_shown_in_the_layer_line(
    wired: WiredFactory, git_workspace: str
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    args = _parse("run", "--profile", "default", "--workspace", git_workspace, "--audit-only")
    assert run(args, setup.deps) == CHILD_STATUS
    assert read_pdp_config(_kept_session(setup)).mode is PolicyMode.AUDIT_ONLY
    assert "mode audit_only" in setup.err.getvalue()


@pytest.mark.parametrize(
    ("claude_args", "headless"),
    [(("-p", "hi"), True), (("--print", "hi"), True), (("-c",), False), (("--model", "m"), False)],
)
def test_headless_is_taken_from_the_pass_through_and_fixed_in_both_files(
    wired: WiredFactory, git_workspace: str, claude_args: tuple[str, ...], headless: bool
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace, *claude_args), setup.deps) == CHILD_STATUS
    session = _kept_session(setup)
    assert read_pdp_config(session).headless is headless
    assert read_hook_config(session).headless is headless
    assert ("headless" in setup.err.getvalue()) is headless


def test_the_pdp_starts_before_the_child_and_stops_after_it(
    wired: WiredFactory, git_workspace: str
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace), setup.deps) == CHILD_STATUS
    assert setup.events == ["pdp:start", "proxy:start", "child", "proxy:stop", "pdp:stop"]
    spec = setup.services[0].spec
    assert spec.session_dir == os.path.realpath(_kept_session(setup))
    assert spec.socket_path == os.path.join(_kept_session(setup), "pdp.sock")
    assert spec.policy_dir == default_policy_dir()


def test_a_pdp_that_does_not_start_ends_the_run_before_the_child(
    wired: WiredFactory, git_workspace: str
) -> None:
    setup = wired(child_status=CHILD_STATUS, pdp_fails=True)
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace), setup.deps) == EXIT_REFUSED
    assert "policy decision point" in setup.err.getvalue()
    assert setup.spawned == []
    assert "child" not in setup.events


def test_run_refuses_without_opa_before_a_session_directory_exists(
    wired: WiredFactory, git_workspace: str, harness_home: str
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    sessions = os.path.join(harness_home, "sessions")
    before = sorted(os.listdir(sessions)) if os.path.isdir(sessions) else []

    def no_opa(_environ: Mapping[str, str], _workspace: str) -> str | None:
        return None

    missing = replace(setup.deps, locate_opa=no_opa)
    assert run(_run_args(git_workspace), missing) == EXIT_REFUSED
    assert "OPA" in setup.err.getvalue()
    assert "opa was not found" in setup.err.getvalue()
    assert setup.spawned == []
    after = sorted(os.listdir(sessions)) if os.path.isdir(sessions) else []
    assert after == before


def test_run_refuses_a_policy_dir_inside_the_workspace(
    wired: WiredFactory, git_workspace: str
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    inside = Path(git_workspace, "policy")
    shutil.copytree(default_policy_dir(), inside)
    moved = replace(setup.deps, policy_dir=str(inside))
    assert run(_run_args(git_workspace), moved) == EXIT_REFUSED
    assert "inside the workspace" in setup.err.getvalue()
    assert setup.spawned == []


def test_run_refuses_an_interpreter_inside_the_workspace(
    wired: WiredFactory, git_workspace: str
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    inside = os.path.join(git_workspace, ".venv", "bin", "python")
    moved = replace(setup.deps, python=inside)
    assert run(_run_args(git_workspace), moved) == EXIT_REFUSED
    assert "hook interpreter" in setup.err.getvalue()
    assert setup.spawned == []


def test_run_without_a_pdp_service_or_opa_locator_is_refused(
    wired: WiredFactory, git_workspace: str
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace), replace(setup.deps, pdp_service=None)) == EXIT_REFUSED
    assert run(_run_args(git_workspace), replace(setup.deps, locate_opa=None)) == EXIT_REFUSED
    assert setup.spawned == []


def test_the_probe_session_of_init_registers_no_hook(
    wired: WiredFactory, git_workspace: str
) -> None:
    setup = wired()
    _init(setup, git_workspace)
    assert setup.runner.settings is not None
    assert setup.runner.settings.hooks is None


def test_the_sandbox_digest_follows_the_hook_registration_shape(
    wired: WiredFactory, git_workspace: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    changed: dict[str, object] = hook_registration("<python>", "<session-dir>")
    changed["PostToolUse"] = []

    def other_shape() -> dict[str, object]:
        return changed

    monkeypatch.setattr("crossguard_harness.settings.hook_registration_shape", other_shape)
    assert run(_run_args(git_workspace), setup.deps) == EXIT_REFUSED
    assert "differs from the one probed at init" in setup.err.getvalue()
    assert setup.spawned == []


def _exchange(session_dir: str, messages: Sequence[dict[str, object]]) -> list[str]:
    """Send each message to the running proxy; return one answer line per message."""
    answers: list[str] = []
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(10)
        sock.connect(os.path.join(session_dir, "proxy.sock"))
        reader = sock.makefile("rb")
        for message in messages:
            sock.sendall(json.dumps(message).encode("utf-8") + b"\n")
            answers.append(reader.readline().decode("utf-8"))
    return answers


def _stub_tool(directory: Path, name: str) -> None:
    directory.mkdir(exist_ok=True)
    path = directory / name
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(0o755)


def test_run_writes_proxy_json_and_the_single_relay_entry_with_no_allow_rule_for_it(
    wired: WiredFactory, git_workspace: str
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace), setup.deps) == CHILD_STATUS, setup.err.getvalue()
    session = _kept_session(setup)
    config = read_proxy_config(session)
    assert config.root_session == setup.spawned[0].env["CROSSGUARD_ROOT_SESSION"]
    assert os.stat(os.path.join(session, "proxy.json")).st_mode & 0o777 == 0o600
    assert [server.name for server in config.mcp_servers] == ["issues"]
    mcp = json.loads(Path(session, "mcp.json").read_text(encoding="utf-8"))
    assert mcp == proxy_registration(setup.deps.python, os.path.realpath(session))
    assert list(mcp["mcpServers"]) == ["crossguard"]
    settings = json.loads(Path(session, "settings.json").read_text(encoding="utf-8"))
    assert not [rule for rule in settings["permissions"]["allow"] if rule.startswith("mcp__")]
    assert "mcp__crossguard" not in json.dumps(settings)


def test_the_proxy_starts_after_the_pdp_and_the_layer_line_shows_what_it_holds(
    wired: WiredFactory, git_workspace: str, base_environ: dict[str, str], real_tmp: Path
) -> None:
    tools = real_tmp / "tools"
    _stub_tool(tools, "gitleaks")
    environ = {**base_environ, "PATH": f"{tools}{os.pathsep}{base_environ['PATH']}"}
    setup = wired(child_status=CHILD_STATUS, environ=environ)
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace), setup.deps) == CHILD_STATUS
    assert setup.events == ["pdp:start", "proxy:start", "child", "proxy:stop", "pdp:stop"]
    line = next(line for line in setup.err.getvalue().splitlines() if "layer MCP proxy" in line)
    assert "MCP proxy: active" in line
    assert "5 git tools" in line
    assert "1 upstream servers declared" in line
    assert "gitleaks found" in line
    spec = setup.proxy_services[0].spec
    assert spec.session_dir == os.path.realpath(_kept_session(setup))
    assert spec.socket_path == os.path.join(spec.session_dir, "proxy.sock")
    assert spec.upstream_servers == 1


def test_the_layer_line_says_when_gitleaks_was_not_found(
    wired: WiredFactory, git_workspace: str, base_environ: dict[str, str], real_tmp: Path
) -> None:
    git_path = shutil.which("git")
    assert git_path is not None
    only_git = real_tmp / "only-git"
    only_git.mkdir()
    (only_git / "git").symlink_to(git_path)
    setup = wired(child_status=CHILD_STATUS, environ={**base_environ, "PATH": str(only_git)})
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace), setup.deps) == CHILD_STATUS, setup.err.getvalue()
    assert "gitleaks not found: every push is refused" in setup.err.getvalue()
    assert read_proxy_config(_kept_session(setup)).gitleaks_path is None


def test_a_proxy_that_does_not_start_ends_the_run_before_the_child(
    wired: WiredFactory, git_workspace: str
) -> None:
    setup = wired(child_status=CHILD_STATUS, proxy_fails=True)
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace), setup.deps) == EXIT_REFUSED
    assert "MCP proxy" in setup.err.getvalue()
    assert setup.spawned == []
    assert "child" not in setup.events
    assert setup.events == ["pdp:start", "proxy:start", "pdp:stop"]


def test_run_without_a_proxy_service_is_refused(wired: WiredFactory, git_workspace: str) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace), replace(setup.deps, proxy_service=None)) == EXIT_REFUSED
    assert "no MCP proxy is configured" in setup.err.getvalue()
    assert setup.spawned == []


def test_the_real_proxy_runs_beside_the_child_and_reports_the_server_it_did_not_start(
    wired: WiredFactory, git_workspace: str
) -> None:
    answers: list[str] = []

    def during_child(plan: LaunchPlan) -> None:
        answers.extend(
            _exchange(
                plan.session_dir,
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                ],
            )
        )

    setup = wired(real_proxy=True, on_child=during_child)
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace), setup.deps) == 0, setup.err.getvalue()
    assert (
        "crossguard harness run: MCP proxy: server issues unavailable: the egress proxy for "
        "containers is not built; a server with an egress list is not started"
    ) in setup.err.getvalue()
    tool_names = [tool["name"] for tool in json.loads(answers[1])["result"]["tools"]]
    assert sorted(tool_names) == [
        "get_decision",
        "git_fetch",
        "git_push",
        "open_pull_request",
        "view_issue",
    ]
    assert not os.path.exists(os.path.join(_kept_session(setup), "proxy.sock"))


def test_the_session_holds_no_credential_and_only_the_proxy_child_does(
    wired: WiredFactory, git_workspace: str, base_environ: dict[str, str]
) -> None:
    token = "ghp_" + "F4keT0ken" * 4
    agent_socket = "/tmp/fake-agent.sock"
    environ = {**base_environ, "GH_TOKEN": token, "SSH_AUTH_SOCK": agent_socket}
    results: list[str] = []

    def during_child(plan: LaunchPlan) -> None:
        results.extend(
            _exchange(
                plan.session_dir,
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "get_decision", "arguments": {"id": "no-such-id"}},
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "view_issue",
                            "arguments": {"repository": "a/b", "number": 1},
                        },
                    },
                ],
            )
        )

    setup = wired(
        child_status=CHILD_STATUS, environ=environ, real_proxy=True, on_child=during_child
    )
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace), setup.deps) == CHILD_STATUS, setup.err.getvalue()

    plan = setup.spawned[0]
    assert "GH_TOKEN" not in plan.env
    assert "SSH_AUTH_SOCK" not in plan.env
    assert token not in " ".join(plan.env.values())
    assert agent_socket not in " ".join(plan.env.values())
    assert token not in " ".join(plan.argv)
    assert token not in setup.err.getvalue()
    session = _kept_session(setup)
    names = sorted(os.listdir(session))
    for expected in (
        "hook.json",
        "mcp.json",
        "pdp.json",
        "proxy.json",
        "proxy.log",
        "settings.json",
    ):
        assert expected in names
    for name in names:
        path = os.path.join(session, name)
        if os.path.isfile(path):
            text = Path(path).read_text(encoding="utf-8", errors="replace")
            assert token not in text, name
            assert agent_socket not in text, name
    assert all(token not in answer for answer in results)
    assert len(results) == 3
    assert "proxy.pdp_unavailable" in results[1]
    assert "proxy.pdp_unavailable" in results[2]


def test_the_proxy_spec_environment_holds_the_credentials_the_plan_lacks(
    wired: WiredFactory, git_workspace: str, base_environ: dict[str, str]
) -> None:
    token = "ghp_" + "F4keT0ken" * 4
    environ = {**base_environ, "GH_TOKEN": token, "SSH_AUTH_SOCK": "/tmp/fake-agent.sock"}
    setup = wired(child_status=CHILD_STATUS, environ=environ)
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace), setup.deps) == CHILD_STATUS
    spec = setup.proxy_services[0].spec
    assert spec.environ["GH_TOKEN"] == token
    assert spec.environ["SSH_AUTH_SOCK"] == "/tmp/fake-agent.sock"
    assert token not in repr(spec)
    plan = setup.spawned[0]
    assert "GH_TOKEN" not in plan.env
    assert "SSH_AUTH_SOCK" not in plan.env


def test_the_probe_session_of_init_keeps_an_empty_mcp_config(
    wired: WiredFactory, git_workspace: str
) -> None:
    setup = wired()
    _init(setup, git_workspace)
    assert setup.runner.mcp == {"mcpServers": {}}


def test_the_sandbox_digest_follows_the_proxy_registration_shape(
    wired: WiredFactory, git_workspace: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)

    def other_shape() -> dict[str, object]:
        return {"mcpServers": {"other": {}}}

    monkeypatch.setattr("crossguard_harness.settings.proxy_registration_shape", other_shape)
    assert run(_run_args(git_workspace), setup.deps) == EXIT_REFUSED
    assert "differs from the one probed at init" in setup.err.getvalue()
    assert setup.spawned == []


def test_mcp_hash_prints_the_descriptor_hash_of_the_tool_on_standard_input(
    wired: WiredFactory,
) -> None:
    tool = {"name": "echo", "description": "d", "inputSchema": {"type": "object"}}
    setup = wired()
    deps = replace(setup.deps, stdin=io.StringIO(json.dumps(tool)))
    assert run(_parse("mcp-hash"), deps) == EXIT_OK
    assert setup.out.getvalue() == descriptor_hash(tool) + "\n"


@pytest.mark.parametrize(
    "text", ["", "not json", "[]", '{"description": "no name"}', "x" * 2_000_000]
)
def test_mcp_hash_refuses_input_that_is_not_one_tool_object(wired: WiredFactory, text: str) -> None:
    setup = wired()
    deps = replace(setup.deps, stdin=io.StringIO(text))
    assert run(_parse("mcp-hash"), deps) == EXIT_REFUSED
    assert "the input is not one MCP tool object" in setup.err.getvalue()
    assert setup.out.getvalue() == ""


@pytest.mark.parametrize(
    ("writable", "said"), [([], True), (["src/**"], False)], ids=["none", "some"]
)
def test_init_and_run_say_when_no_file_can_be_changed(
    wired: WiredFactory, git_workspace: str, git: GitRunner, writable: list[str], said: bool
) -> None:
    path = Path(git_workspace, "security-arch.yaml")
    manifest = Manifest.from_yaml(path.read_text(encoding="utf-8")).model_dump(mode="json")
    manifest["agent"]["profiles"]["default"]["writable_paths"] = writable
    path.write_text(json.dumps(manifest), encoding="utf-8")
    git(git_workspace, "commit", "-q", "-am", "manifest")
    git(git_workspace, "update-ref", "refs/remotes/origin/main", "HEAD")
    setup = wired()
    where = ("--profile", "default", "--workspace", git_workspace)
    assert run(_parse("init", *where), setup.deps) == EXIT_OK, setup.err.getvalue()
    assert run(_parse("run", *where), setup.deps) == EXIT_OK, setup.err.getvalue()
    for stream in (setup.out, setup.err):
        assert ("profile 'default' names no writable_paths" in stream.getvalue()) == said


@pytest.mark.parametrize(
    ("asks_first", "named"), [([], "click, look"), (["click"], "look"), (["click", "look"], None)]
)
def test_init_names_the_tools_that_ask_nobody(
    wired: WiredFactory,
    git_workspace: str,
    git: GitRunner,
    asks_first: list[str],
    named: str | None,
) -> None:
    path = Path(git_workspace, "security-arch.yaml")
    manifest = Manifest.from_yaml(path.read_text(encoding="utf-8")).model_dump(mode="json")
    server = {
        "name": "browser",
        "image": "example/browser",
        "image_digest": "sha256:" + "0" * 64,
        "tools": {"look": "1" * 64, "click": "2" * 64},
        "asks_first": asks_first,
    }
    manifest["agent"]["profiles"]["default"]["mcp_servers"] = [server]
    path.write_text(json.dumps(manifest), encoding="utf-8")
    git(git_workspace, "commit", "-q", "-am", "manifest")
    git(git_workspace, "update-ref", "refs/remotes/origin/main", "HEAD")
    setup = wired()
    where = ("--profile", "default", "--workspace", git_workspace)
    assert run(_parse("init", *where), setup.deps) == EXIT_OK, setup.err.getvalue()
    lines = [line for line in setup.out.getvalue().splitlines() if "nobody is asked" in line]
    assert len(lines) == (0 if named is None else 1)
    if named is not None:
        assert lines[0].startswith(f"MCP server 'browser': nobody is asked before {named}, also")
    assert run(_run_args(git_workspace), setup.deps) == EXIT_OK
    facts = read_pdp_config(_kept_session(setup)).profile_facts
    assert facts.mcp_asks_first == {"browser": tuple(sorted(asks_first))}


@pytest.mark.parametrize(
    ("arguments", "resumed"),
    [
        ([], False),
        (["-p", "go on"], False),
        (["--model", "x", "say -c"], False),
        (["--continue"], True),
        (["-c"], True),
        (["-pc"], True),
        (["--resume", "x"], True),
        (["--resume=x"], True),
        (["-r"], True),
        (["-rx"], True),
        (["--from-pr=7"], True),
        (["--teleport"], True),
        (["--fork-session"], True),
    ],
)
def test_a_session_that_may_go_on_with_an_earlier_conversation_is_marked(
    wired: WiredFactory, git_workspace: str, arguments: list[str], resumed: bool
) -> None:
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    assert run(_run_args(git_workspace, "--", *arguments), setup.deps) == CHILD_STATUS
    assert read_pdp_config(_kept_session(setup)).resumed is resumed


def test_the_hook_after_a_call_is_there_for_every_tool() -> None:
    hooks = hook_registration("python", "/s")
    assert hooks["PostToolUse"] == hooks["PostToolUseFailure"]
    entry = json.loads(json.dumps(hooks["PostToolUse"]))[0]
    assert entry["matcher"] == "*"
    # A failure of this hook stops nothing: the person is asked again.
    assert "onFailure" not in entry["hooks"][0]
    assert hook_after.SOCKET_NAME == SOCKET_NAME


@pytest.mark.parametrize("opened", [None, 0, 1], ids=["as-generated", "directory", "content"])
def test_the_hook_is_told_that_git_is_closed_by_the_settings_that_close_it(
    wired: WiredFactory, git_workspace: str, monkeypatch: pytest.MonkeyPatch, opened: int | None
) -> None:
    """When one of the two rules for ``.git`` is gone, the hook no longer counts on it."""
    setup = wired(child_status=CHILD_STATUS)
    _init(setup, git_workspace)
    if opened is not None:
        rule = (f"Edit(/{git_workspace}/.git)", f"Edit(/{git_workspace}/.git/**)")[opened]

        def without(profile: SandboxProfile) -> ClaudeSettings:
            settings = render_settings(profile)
            deny = settings.permissions.deny
            assert rule in deny
            kept = tuple(entry for entry in deny if entry != rule)
            permissions = settings.permissions.model_copy(update={"deny": kept})
            return settings.model_copy(update={"permissions": permissions})

        monkeypatch.setattr("crossguard_harness.cli.render_settings", without)
    assert run(_run_args(git_workspace), setup.deps) == CHILD_STATUS
    assert read_hook_config(_kept_session(setup)).git_is_closed is (opened is None)


def test_in_a_linked_worktree_both_git_directories_have_to_be_closed() -> None:
    closed = SimpleNamespace(
        permissions=SimpleNamespace(deny=("Edit(//r/.git)", "Edit(//r/.git/**)"))
    )
    settings = cast("ClaudeSettings", closed)
    assert closed_to_commands(settings, "/r/.git")
    assert not closed_to_commands(settings, "/r/.git/worktrees/w")


def test_two_servers_of_one_name_are_refused_at_the_start(
    wired: WiredFactory, git_workspace: str, git: GitRunner
) -> None:
    """The proxy would start the first one, and the marks of the last would count."""
    path = Path(git_workspace, "security-arch.yaml")
    manifest = Manifest.from_yaml(path.read_text(encoding="utf-8")).model_dump(mode="json")
    server: dict[str, object] = {
        "image": "example/browser",
        "image_digest": "sha256:" + "0" * 64,
        "tools": {"act": "1" * 64},
    }
    servers = [
        {**server, "name": "browser", "asks_first": ["act"]},
        {**server, "name": "other"},
        {**server, "name": "browser"},
    ]
    setup = wired()
    _init(setup, git_workspace)
    manifest["agent"]["profiles"]["default"]["mcp_servers"] = servers
    path.write_text(json.dumps(manifest), encoding="utf-8")
    git(git_workspace, "commit", "-q", "-am", "manifest")
    git(git_workspace, "update-ref", "refs/remotes/origin/main", "HEAD")
    for command in ("init", "run"):
        args = _parse(command, "--profile", "default", "--workspace", git_workspace)
        assert run(args, setup.deps) == EXIT_REFUSED
    said = setup.err.getvalue()
    assert said.count("more than one MCP server of the same name: 'browser'") == 2
    assert setup.spawned == []
