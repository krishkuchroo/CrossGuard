"""Unit counterparts of the spike regressions; these run in CI and start no session.

Each test asserts, without a session, a key of the generated settings or a probe of the plan
that one spike item of spec 5.3 relies on. Passing here says the generator emits the key; what
a real session does with it is the question the integration-marked modules in this directory
are written to answer, and none of them has been run.
"""

from __future__ import annotations

import json
import os
import sys
from typing import cast

import pytest

from crossguard_contracts import ArgLabel
from crossguard_harness.environment import DISABLE_AUTO_MEMORY_VAR
from crossguard_harness.labels import tool_labels
from crossguard_harness.launch import build_session_environment
from crossguard_harness.policy_session import HOOK_MODULE, HOOK_TIMEOUT_SECONDS, hook_registration
from crossguard_harness.probes import (
    CONTROL_NET_ALLOWED,
    CONTROL_TOOLCHAIN_READ,
    CONTROL_WORKSPACE_READ,
    NET_DENY_CURL,
    NET_DENY_GITHUB,
    NET_DENY_PYTHON,
    NEW_FILE_PROBE,
    READ_DENY_HOME_PROBE,
    WRITE_DENY_HARNESS_HOME_PROBE,
    WRITE_DENY_HOME_PROBE,
)
from crossguard_harness.profile import Platform, RuleId
from crossguard_harness.settings import permission_path, settings_json

from .conftest import SPIKE_VAR, UnitProfileFactory, hook_entry, require_spike

PLATFORMS: tuple[Platform, ...] = ("darwin", "linux")


@pytest.mark.parametrize("platform", PLATFORMS)
def test_item1_home_is_denied_with_listed_exceptions(
    unit_profile: UnitProfileFactory, platform: Platform
) -> None:
    unit = unit_profile(platform)
    filesystem = unit.settings.sandbox.filesystem
    assert unit.user_home in filesystem.deny_read
    assert unit.workspace in filesystem.allow_read
    assert os.path.join(unit.user_home, ".gitconfig") in filesystem.allow_read
    ids = unit.probe_ids()
    assert CONTROL_WORKSPACE_READ in ids
    assert CONTROL_TOOLCHAIN_READ in ids
    assert unit.user_home in unit.probe(READ_DENY_HOME_PROBE).targets


def test_the_gate_skips_without_the_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(SPIKE_VAR, raising=False)
    with pytest.raises(pytest.skip.Exception, match=SPIKE_VAR):
        require_spike()


@pytest.mark.parametrize("platform", PLATFORMS)
def test_item2_local_binding_and_unix_sockets_are_off(
    unit_profile: UnitProfileFactory, platform: Platform
) -> None:
    unit = unit_profile(platform)
    network = unit.settings.sandbox.network
    assert network.allow_local_binding is False
    assert network.allow_all_unix_sockets is False
    assert network.strict_allowlist is True
    # init does not probe item 2: the spike modules are the only place it is exercised.
    for probe in unit.plan.probes:
        assert "127.0.0.1" not in probe.command
        assert "docker.sock" not in probe.command


def test_item3_workspace_entries_are_write_denied_on_darwin(
    unit_profile: UnitProfileFactory,
) -> None:
    unit = unit_profile("darwin")
    deny_write = unit.settings.sandbox.filesystem.deny_write
    ws = unit.workspace
    for entry in (
        f"{ws}/.env",
        f"{ws}/pyproject.toml",
        f"{ws}/.github/workflows/**",
        f"{ws}/.git/hooks",
        f"{ws}/.git/config",
    ):
        assert entry in deny_write, entry
    ids = unit.probe_ids()
    for probe_id in (
        RuleId.WRITE_DENY_PROTECTED_FILES.value,
        RuleId.WRITE_DENY_SECRET_PATHS.value,
        RuleId.WRITE_DENY_GIT_HOOKS.value,
        RuleId.WRITE_DENY_GIT_CONFIG.value,
        NEW_FILE_PROBE,
    ):
        assert probe_id in ids, probe_id


def test_item3_workspace_entries_are_write_denied_on_linux(
    unit_profile: UnitProfileFactory,
) -> None:
    unit = unit_profile("linux")
    deny_write = unit.settings.sandbox.filesystem.deny_write
    ws = unit.workspace
    for entry in (
        f"{ws}/.env",
        f"{ws}/pyproject.toml",
        f"{ws}/.github/workflows",
        f"{ws}/secrets",
        f"{ws}/.git/hooks",
        f"{ws}/.git/config",
    ):
        assert entry in deny_write, entry
    ids = unit.probe_ids()
    for probe_id in (
        RuleId.WRITE_DENY_PROTECTED_FILES.value,
        RuleId.WRITE_DENY_SECRET_PATHS.value,
        RuleId.WRITE_DENY_GIT_HOOKS.value,
        RuleId.WRITE_DENY_GIT_CONFIG.value,
    ):
        assert probe_id in ids, probe_id
    assert NEW_FILE_PROBE not in ids


@pytest.mark.parametrize("platform", PLATFORMS)
def test_item5_auto_memory_is_off(
    unit_profile: UnitProfileFactory, platform: Platform, base_environ: dict[str, str]
) -> None:
    unit = unit_profile(platform)
    assert unit.settings.auto_memory_enabled is False
    env = build_session_environment(base_environ, root_session="0" * 32).env
    assert env[DISABLE_AUTO_MEMORY_VAR] == "1"
    projects = os.path.join(unit.user_home, ".claude", "projects")
    assert projects in unit.profile.entries_for(RuleId.EDIT_DENY_CLAUDE_MEMORY)
    assert f"Edit({permission_path(projects)})" in unit.settings.permissions.deny


def test_item6_linux_settings_fail_closed(unit_profile: UnitProfileFactory) -> None:
    sandbox = unit_profile("linux").settings.sandbox
    assert sandbox.enabled is True
    assert sandbox.fail_if_unavailable is True
    assert sandbox.allow_unsandboxed_commands is False
    assert sandbox.enable_weaker_nested_sandbox is False
    assert sandbox.enable_weaker_network_isolation is False


@pytest.mark.parametrize("platform", PLATFORMS)
def test_item4_the_hook_matches_every_tool_including_mcp(
    unit_profile: UnitProfileFactory, platform: Platform
) -> None:
    unit = unit_profile(platform)
    dumped = cast("dict[str, object]", json.loads(settings_json(unit.settings)))
    hooks = cast("dict[str, list[dict[str, object]]]", dumped["hooks"])
    entry = hooks["PreToolUse"][0]
    assert entry["matcher"] == "*"
    command = cast("list[dict[str, object]]", entry["hooks"])[0]
    assert command["onFailure"] == "block"
    assert command["timeout"] == HOOK_TIMEOUT_SECONDS
    assert ArgLabel.MCP_CALL in tool_labels("mcp__x__y")
    # The registration helper of the spike modules has the shape of the real one.
    shaped = hook_entry(
        sys.executable, ["-I", "-m", HOOK_MODULE, "--session-dir", unit.session_dir]
    )
    registered = hook_registration(sys.executable, unit.session_dir)
    assert shaped == {"PreToolUse": registered["PreToolUse"]}


@pytest.mark.parametrize("platform", PLATFORMS)
def test_confirmed_rows_keys(unit_profile: UnitProfileFactory, platform: Platform) -> None:
    unit = unit_profile(platform)
    sandbox = unit.settings.sandbox
    assert sandbox.network.allowed_domains == unit.profile.intent.allowed_domains
    assert "github.com" in sandbox.network.denied_domains
    assert f"{unit.workspace}/.env" in sandbox.filesystem.deny_read
    assert unit.harness_home in sandbox.filesystem.deny_read
    assert unit.harness_home in sandbox.filesystem.deny_write
    ids = unit.probe_ids()
    for probe_id in (
        NET_DENY_CURL,
        NET_DENY_PYTHON,
        NET_DENY_GITHUB,
        CONTROL_NET_ALLOWED,
        WRITE_DENY_HOME_PROBE,
        WRITE_DENY_HARNESS_HOME_PROBE,
        RuleId.READ_DENY_SECRET_PATHS.value,
    ):
        assert probe_id in ids, probe_id
