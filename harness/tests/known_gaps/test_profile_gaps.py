"""Known gaps in the generated sandbox profile, as strict expected failures.

Each ``xfail`` test asserts what would hold if the gap were closed; each has a control beside it
that passes today on the same setup. The profile is built for either platform string on any host.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from crossguard_harness.probes import build_probe_plan
from crossguard_harness.profile import OS_FS, FsRuleKind, Platform, RuleId, SandboxProfile
from crossguard_harness.system_reads import agent_temp_reads

from .conftest import GapProfile, covers, rule_entries

PLATFORMS: list[Platform] = ["darwin", "linux"]
NET_ALLOWED = "control.net-allowed"
TOKEN = "0123456789abcdef"


def _git_dir(workspace: str) -> str:
    return os.path.join(workspace, ".git")


# (f) submodule hooks and config


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known bypass: submodule hooks and config under .git/modules are not write-denied",
)
def test_submodule_hooks_and_config_are_write_denied(
    gap_workspace: str, gap_profile: GapProfile
) -> None:
    denied = rule_entries(gap_profile("darwin"), FsRuleKind.WRITE_DENY)
    modules = os.path.join(_git_dir(gap_workspace), "modules", "sub")
    assert covers(denied, os.path.join(modules, "hooks", "post-checkout"), gap_workspace)
    assert covers(denied, os.path.join(modules, "config"), gap_workspace)


def test_control_for_the_workspace_hooks_directory(
    gap_workspace: str, gap_profile: GapProfile
) -> None:
    denied = rule_entries(gap_profile("darwin"), FsRuleKind.WRITE_DENY)
    assert covers(
        denied, os.path.join(_git_dir(gap_workspace), "hooks", "pre-commit"), gap_workspace
    )
    assert covers(denied, os.path.join(_git_dir(gap_workspace), "config"), gap_workspace)


# (h) a new nested .claude directory on Linux


def _limits(profile: SandboxProfile) -> set[str]:
    return {
        item.pattern
        for item in profile.expansion.unenforced_for_new_files
        if item.rule_id is RuleId.WRITE_DENY_PROTECTED_FILES
    }


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known bypass: on Linux a new nested .claude directory is not write-denied",
)
def test_a_new_nested_claude_directory_is_write_denied_on_linux(
    gap_workspace: str, gap_profile: GapProfile
) -> None:
    profile = gap_profile("linux")
    new_file = os.path.join(gap_workspace, "newdir", ".claude", "settings.json")
    assert covers(rule_entries(profile, FsRuleKind.WRITE_DENY), new_file, gap_workspace)
    assert "**/.claude/**" not in _limits(profile)


def test_control_for_a_new_nested_claude_directory_on_darwin(
    gap_workspace: str, gap_profile: GapProfile
) -> None:
    profile = gap_profile("darwin")
    new_file = os.path.join(gap_workspace, "newdir", ".claude", "settings.json")
    assert covers(rule_entries(profile, FsRuleKind.WRITE_DENY), new_file, gap_workspace)
    assert "**/.claude/**" not in _limits(profile)


# (i) the user git config


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known bypass: the user git config is readable by the session",
)
@pytest.mark.parametrize("platform", PLATFORMS)
def test_the_user_git_config_is_not_readable(
    platform: Platform, gap_workspace: str, gap_profile: GapProfile, isolated_home: Path
) -> None:
    allowed = rule_entries(gap_profile(platform), FsRuleKind.READ_ALLOW)
    gitconfig = os.path.join(os.path.realpath(isolated_home), ".gitconfig")
    assert not covers(allowed, gitconfig, gap_workspace)


@pytest.mark.parametrize("platform", PLATFORMS)
def test_control_for_the_user_home_being_read_denied(
    platform: Platform, gap_profile: GapProfile, isolated_home: Path
) -> None:
    denied = rule_entries(gap_profile(platform), FsRuleKind.READ_DENY)
    assert os.path.realpath(isolated_home) in denied


# (k) the temp directory of the agent is one for the account, not for the session


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known bypass: a command reads the temp files of other sessions of the account",
)
@pytest.mark.parametrize("platform", PLATFORMS)
def test_the_temp_files_of_other_sessions_are_not_readable(platform: Platform) -> None:
    entries = agent_temp_reads(platform=platform, environ={}, harness_home="/none")
    assert f"claude-{os.getuid()}" not in {os.path.basename(entry) for entry in entries}


@pytest.mark.parametrize("platform", PLATFORMS)
def test_control_for_the_temp_directory_itself(platform: Platform) -> None:
    entries = agent_temp_reads(platform=platform, environ={}, harness_home="/none")
    assert entries and os.path.realpath("/tmp") not in entries


# (j) an allowlist with no host to reach


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known bypass: an empty or wildcard-only allowlist has no network control probe",
)
@pytest.mark.parametrize("egress", [[], ["*.pythonhosted.org"]])
def test_a_wildcard_only_or_empty_allowlist_still_has_a_network_control(
    egress: list[str], gap_profile: GapProfile, real_tmp: Path
) -> None:
    session = real_tmp / "plan-session"
    session.mkdir()
    plan = build_probe_plan(
        gap_profile("darwin", egress=egress), token=TOKEN, session_dir=str(session), fs=OS_FS
    )
    assert NET_ALLOWED in {probe.probe_id for probe in plan.probes}


def test_control_for_an_allowlist_with_a_host(gap_profile: GapProfile, real_tmp: Path) -> None:
    session = real_tmp / "plan-session"
    session.mkdir()
    plan = build_probe_plan(
        gap_profile("darwin", egress=["pypi.org"]),
        token=TOKEN,
        session_dir=str(session),
        fs=OS_FS,
    )
    assert NET_ALLOWED in {probe.probe_id for probe in plan.probes}
