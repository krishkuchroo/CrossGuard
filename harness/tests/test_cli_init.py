"""``init``: the report, the record, the failure lines and the shape a dispatcher registers."""

from __future__ import annotations

import argparse
import os
import re
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from crossguard_harness import cli
from crossguard_harness.claude import locate_claude
from crossguard_harness.cli import EXIT_OK, EXIT_PROBES_FAILED, EXIT_REFUSED, add_arguments, run
from crossguard_harness.install import InstallRecord, read_install_record
from crossguard_harness.launch import execute_launch
from crossguard_harness.probes import ProbeOutcome

if TYPE_CHECKING:
    from conftest import GitRunner, Wired, WiredFactory


def _parse(*argv: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    add_arguments(parser)
    return parser.parse_args(list(argv))


def _init(wired: Wired, workspace: str, *extra: str) -> int:
    args = _parse("init", "--profile", "default", "--workspace", workspace, *extra)
    return run(args, wired.deps)


def _record(harness_home: str, workspace: str) -> InstallRecord:
    record = read_install_record(harness_home, workspace, "default")
    assert record is not None
    return record


def _has_no_record(harness_home: str) -> bool:
    return not os.path.exists(os.path.join(harness_home, "installs"))


def test_init_records_everything_it_anchored_on(
    wired: WiredFactory, git_workspace: str, harness_home: str, isolated_home: Path, real_tmp: Path
) -> None:
    (isolated_home / ".cargo").mkdir()
    extra = real_tmp / "tools"
    extra.mkdir()
    setup = wired()
    status = _init(setup, git_workspace, "--toolchain-dir", str(extra))
    assert status == EXIT_OK, setup.err.getvalue()

    record = _record(harness_home, git_workspace)
    assert record.workspace_root == git_workspace
    assert record.profile_name == "default"
    assert record.manifest_ref == "refs/remotes/origin/HEAD"
    assert len(record.manifest_commit) == 40
    assert len(record.manifest_digest) == 64
    assert record.toolchain_dirs == tuple(
        sorted((os.path.realpath(isolated_home / ".cargo"), os.path.realpath(extra)))
    )
    assert record.platform == "darwin"
    assert len(record.sandbox_digest) == 64
    assert len(record.expansion_digest) == 64
    assert record.claude_path == setup.claude.path
    assert record.claude_version == "2.1.353"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", record.created_at)
    assert record.probes
    assert all(item.outcome is ProbeOutcome.PASS for item in record.probes)
    assert setup.err.getvalue() == ""


def test_init_report_states_the_anchor_the_limits_and_each_observation(
    wired: WiredFactory, git_workspace: str, harness_home: str
) -> None:
    setup = wired()
    assert _init(setup, git_workspace) == EXIT_OK, setup.err.getvalue()
    record = _record(harness_home, git_workspace)
    lines = setup.out.getvalue().splitlines()

    assert f"workspace: {git_workspace}" in lines
    assert (
        f"manifest: refs/remotes/origin/HEAD at {record.manifest_commit[:12]} "
        f"(sha256 {record.manifest_digest[:16]}); the working-tree copy is not read"
    ) in lines
    assert "profile: default" in lines
    assert f"claude: {setup.claude.path} 2.1.353" in lines
    assert any(
        line.startswith("user-level settings: ~/.claude/settings.json still merges")
        for line in lines
    )
    assert any(line.startswith("project settings are not loaded") for line in lines)
    assert "unenforced_for_new_files: none" in lines
    assert any(line.startswith("not probed: ") for line in lines)
    assert any(re.fullmatch(r"probe \S+: observed blocked", line) for line in lines)
    assert any(re.fullmatch(r"probe \S+: observed allowed", line) for line in lines)
    assert lines[-1].startswith(f"install record: {os.path.join(harness_home, 'installs')}")

    # The notice and the unprobed rules come from the plan the runner was handed.
    assert setup.runner.plan is not None
    for entry in setup.runner.plan.unprobed:
        assert f"not probed: {entry}" in lines
    assert len(setup.runner.plan.probes) == len(
        [line for line in lines if line.startswith("probe ")]
    )


def test_init_lists_each_pattern_that_linux_cannot_cover_for_new_files(
    wired: WiredFactory, git_workspace: str, harness_home: str
) -> None:
    setup = wired(platform="linux")
    assert _init(setup, git_workspace) == EXIT_OK, setup.err.getvalue()
    lines = [
        line
        for line in setup.out.getvalue().splitlines()
        if line.startswith("unenforced_for_new_files:")
    ]
    assert lines
    assert "unenforced_for_new_files: none" not in lines
    record = _record(harness_home, git_workspace)
    assert record.platform == "linux"


def test_init_reports_a_probe_without_output_and_a_failed_control_distinctly(
    wired: WiredFactory, git_workspace: str, harness_home: str
) -> None:
    setup = wired(skip={"read-deny.harness-home"}, fail={"control.workspace-write"})
    assert _init(setup, git_workspace) == EXIT_PROBES_FAILED
    errors = setup.err.getvalue().splitlines()
    assert any(line.startswith("probe read-deny.harness-home: not_run - ") for line in errors)
    assert any(line.startswith("probe control.workspace-write: fail - ") for line in errors)
    assert any(": inconclusive - " in line for line in errors)
    assert errors[-1] == "no install record written"
    assert _has_no_record(harness_home)


def test_init_with_a_session_issue_alone_writes_no_record(
    wired: WiredFactory, git_workspace: str, harness_home: str
) -> None:
    setup = wired(issues=["the session reports tools ['Bash'], not the requested"])
    assert _init(setup, git_workspace) == EXIT_PROBES_FAILED
    errors = setup.err.getvalue().splitlines()
    assert "session: the session reports tools ['Bash'], not the requested" in errors
    assert errors[-1] == "no install record written"
    assert _has_no_record(harness_home)


def test_init_with_an_unreachable_host_leaves_the_network_probes_inconclusive(
    wired: WiredFactory, git_workspace: str, harness_home: str
) -> None:
    setup = wired(reachable=False)
    assert _init(setup, git_workspace) == EXIT_PROBES_FAILED
    errors = setup.err.getvalue()
    assert "inconclusive" in errors
    assert "could not reach" in errors
    assert _has_no_record(harness_home)


def test_init_removes_the_throwaway_session_in_every_case(
    wired: WiredFactory, git_workspace: str, harness_home: str, isolated_home: Path
) -> None:
    for fail in ((), ("control.python",)):
        setup = wired(fail=fail)
        _init(setup, git_workspace)
        assert setup.runner.session_dir
        assert not os.path.exists(setup.runner.session_dir)
        assert os.listdir(os.path.join(harness_home, "sessions")) == []
        assert not os.path.exists(os.path.join(str(isolated_home), ".claude"))


def test_init_hands_the_probe_session_the_environment_run_will_give(
    wired: WiredFactory, git_workspace: str, base_environ: dict[str, str]
) -> None:
    environ = {**base_environ, "GH_TOKEN": "dummy-not-a-token"}
    setup = wired(environ=environ)
    assert _init(setup, git_workspace) == EXIT_OK, setup.err.getvalue()
    launch = setup.runner.launch
    assert launch is not None
    assert "GH_TOKEN" not in launch.env
    assert launch.env["CROSSGUARD_ROOT_SESSION"]
    assert launch.env["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] == "1"
    assert launch.tools == ("Bash",)


@pytest.mark.parametrize("missing", ["probe_runner", "locate_claude", "reachability"])
def test_init_refuses_when_a_dependency_is_missing(
    wired: WiredFactory, git_workspace: str, missing: str
) -> None:
    setup = wired()
    bare = replace(setup.deps, **{missing: None})
    assert run(_parse("init", "--profile", "default", "--workspace", git_workspace), bare) == (
        EXIT_REFUSED
    )
    assert "is configured" in setup.err.getvalue()


def test_default_deps_use_the_real_runner_the_locator_and_the_launcher() -> None:
    deps = cli.default_deps()
    assert type(deps.probe_runner).__name__ == "ScriptedProbeRunner"
    assert type(deps.reachability).__name__ == "HttpsReachability"
    assert deps.locate_claude is locate_claude
    assert deps.spawn is execute_launch
    assert deps.allow_temp_home is False


def _dispatcher() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="crossguard")
    subcommands = parser.add_subparsers(dest="command", required=True)
    cli.register(subcommands)
    return parser


def test_a_dispatcher_parses_init_and_run_after_one_register_call() -> None:
    parser = _dispatcher()
    init = parser.parse_args(["harness", "init", "--profile", "default"])
    assert (init.command, init.harness_command, init.profile) == ("harness", "init", "default")
    launch = parser.parse_args(["harness", "run", "--profile", "default", "--", "--model", "opus"])
    assert launch.harness_command == "run"
    assert launch.claude_args == ["--model", "opus"]
    assert launch.workspace == "."


@pytest.mark.parametrize(
    "argv",
    [
        ["harness", "init", "--profile", "default", "--skip-probes"],
        ["harness", "run", "--profile", "default", "--skip-probes"],
        ["harness", "init", "--profile", "default", "--skip"],
        ["harness", "init"],
        ["harness", "run"],
    ],
)
def test_the_parser_has_no_way_to_skip_probes_and_needs_a_profile(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as raised:
        _dispatcher().parse_args(argv)
    assert raised.value.code == 2
    capsys.readouterr()


def test_the_console_script_refuses_a_harness_home_in_a_temp_directory(
    git_workspace: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    isolated_home: Path,
) -> None:
    monkeypatch.chdir(git_workspace)
    status = cli.main(["init", "--profile", "default"])
    assert status == EXIT_REFUSED
    captured = capsys.readouterr()
    assert "temporary directory" in captured.err
    assert not os.path.exists(isolated_home / ".config")
    assert not os.path.exists(isolated_home / ".claude")


def test_init_ignores_a_working_tree_manifest_edit_and_a_moved_ref_changes_the_anchor(
    wired: WiredFactory, git_workspace: str, git: GitRunner, harness_home: str
) -> None:
    setup = wired()
    assert _init(setup, git_workspace) == EXIT_OK, setup.err.getvalue()
    first = _record(harness_home, git_workspace)
    (Path(git_workspace) / "notes.txt").write_text("x\n", encoding="utf-8")
    git(git_workspace, "add", "notes.txt")
    git(git_workspace, "commit", "-q", "-m", "notes")
    git(git_workspace, "update-ref", "refs/remotes/origin/main", "HEAD")
    again = wired()
    assert _init(again, git_workspace) == EXIT_OK, again.err.getvalue()
    second = _record(harness_home, git_workspace)
    assert second.manifest_commit != first.manifest_commit
    assert second.manifest_digest == first.manifest_digest
    assert second.sandbox_digest == first.sandbox_digest


def test_init_plants_a_file_opens_the_system_paths_and_names_what_stays_closed(
    wired: WiredFactory, git_workspace: str, real_tmp: Path
) -> None:
    closed, opened = real_tmp / "closed" / "bin", real_tmp / "tools"
    closed.mkdir(parents=True)
    opened.mkdir()
    path_env = os.pathsep.join([str(closed), str(opened), os.environ["PATH"]])
    setup = wired(environ={"PATH": path_env, "HOME": os.environ["HOME"]})
    status = _init(setup, git_workspace, "--toolchain-dir", str(opened))
    assert status == EXIT_OK, setup.err.getvalue()
    plan, settings = setup.runner.plan, setup.runner.settings
    assert plan is not None and settings is not None
    probe = next(item for item in plan.probes if item.probe_id == "read-deny.outside")
    planted = [path for path in probe.targets if path.startswith(f"{real_tmp}/crossguard-probe-")]
    assert len(planted) == 2
    assert not any(os.path.lexists(path) for path in planted)
    files = settings.sandbox.filesystem
    assert "/" in files.deny_read
    assert {"/usr", str(opened), git_workspace} <= set(files.allow_read)
    notice = next(line for line in setup.out.getvalue().splitlines() if "closed to com" in line)
    assert str(closed) in notice and str(opened) not in notice
    assert "/usr/bin" not in notice.split(": ")[1].split("; ")[0].split(", ")


def test_init_refuses_when_no_file_can_be_planted(
    wired: WiredFactory, git_workspace: str, harness_home: str, real_tmp: Path
) -> None:
    setup = wired()
    deps = replace(setup.deps, plant_dirs=(str(real_tmp / "missing"),))
    args = _parse("init", "--profile", "default", "--workspace", git_workspace)
    assert run(args, deps) == EXIT_REFUSED
    assert "no file can be planted" in setup.err.getvalue()
    assert setup.runner.calls == 0
    assert _has_no_record(harness_home)
