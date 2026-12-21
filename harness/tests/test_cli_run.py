"""``run``: refusals before anything is written, then the launch plan handed to the spawn."""

from __future__ import annotations

import argparse
import json
import os
import shutil
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from crossguard_contracts import PolicyMode
from crossguard_harness.claude import ClaudeBinary
from crossguard_harness.cli import EXIT_OK, EXIT_REFUSED, add_arguments, run
from crossguard_harness.hook_config import read_hook_config
from crossguard_harness.install import (
    PROBE_SETTINGS_NAME,
    InstallRecord,
    install_refusals,
    read_install_record,
)
from crossguard_harness.pdp_config import read_pdp_config
from crossguard_harness.policy_bundle import bundle_version, default_policy_dir
from crossguard_harness.policy_session import hook_registration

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
    assert "MCP proxy: not_built" in stderr

    assert sorted(os.listdir(session)) == ["hook.json", "mcp.json", "pdp.json", "settings.json"]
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
    assert setup.events == ["pdp:start", "child", "pdp:stop"]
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
