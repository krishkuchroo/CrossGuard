"""``run``: refusals before anything is written, then the launch plan handed to the spawn."""

from __future__ import annotations

import argparse
import os
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

from crossguard_harness.claude import ClaudeBinary
from crossguard_harness.cli import EXIT_OK, EXIT_REFUSED, add_arguments, run
from crossguard_harness.install import (
    PROBE_SETTINGS_NAME,
    InstallRecord,
    install_refusals,
    read_install_record,
)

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
    assert "hooks and policy decision point: not_built" in stderr
    assert "MCP proxy: not_built" in stderr

    assert sorted(os.listdir(session)) == ["mcp.json", "settings.json"]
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
