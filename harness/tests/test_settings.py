"""Settings rendering: path syntaxes, permission rules, network, digests and golden files."""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest
from pydantic import ValidationError

from crossguard_contracts import Manifest
from crossguard_harness.base import HarnessError
from crossguard_harness.environment import SESSION_DENIED_NAMES
from crossguard_harness.gitsource import resolve_git_dirs
from crossguard_harness.install import create_session_dir
from crossguard_harness.profile import (
    GITHUB_DENIED_DOMAINS,
    Platform,
    ProfileInputs,
    SandboxProfile,
    build_profile,
)
from crossguard_harness.settings import (
    SETTINGS_MAX_BYTES,
    ClaudeSettings,
    check_settings_size,
    compute_digests,
    render_settings,
    settings_json,
    write_session_files,
)
from crossguard_harness.system_reads import SYSTEM_READS, SystemRead
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST

GOLDEN = Path(__file__).parent / "golden"
Build = Callable[..., SandboxProfile]


def _manifest(**profile_updates: list[str]) -> Manifest:
    data = Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8")).model_dump(mode="json")
    data["agent"]["profiles"]["default"].update(profile_updates)
    return Manifest.model_validate(data)


@pytest.fixture
def workspace(git_workspace: str, isolated_home: Path) -> str:
    for relative in (".env", "secrets/key.txt", "CLAUDE.md", "docs/CLAUDE.md"):
        path = os.path.join(git_workspace, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("x\n")
    (isolated_home / ".ssh").mkdir()
    return git_workspace


@pytest.fixture
def build(
    harness_home: str, isolated_home: Path, base_environ: dict[str, str]
) -> Callable[..., SandboxProfile]:
    def make(
        workspace: str, platform: Platform = "darwin", manifest: Manifest | None = None
    ) -> SandboxProfile:
        dirs = resolve_git_dirs(workspace, environ=base_environ)
        return build_profile(
            ProfileInputs(
                manifest=manifest or _manifest(),
                manifest_digest="0" * 64,
                profile_name="default",
                platform=platform,
                workspace_root=workspace,
                harness_home=harness_home,
                user_home=str(isolated_home),
                toolchain_dirs=(),
                system_reads=("/et[c]", "/usr"),
                git_dir=dirs.git_dir,
                git_common_dir=dirs.common_dir,
            )
        )

    return make


def _rendered(profile: SandboxProfile, *, probe: bool = False) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(settings_json(render_settings(profile, probe=probe)))
    return loaded


def _sandbox_lists(rendered: dict[str, Any]) -> dict[str, list[str]]:
    lists: dict[str, list[str]] = rendered["sandbox"]["filesystem"]
    return lists


def _path_rules(rendered: dict[str, Any]) -> list[str]:
    rules: list[str] = rendered["permissions"]["deny"] + rendered["permissions"]["allow"]
    return [rule for rule in rules if not rule.startswith("WebFetch(")]


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_sandbox_lists_use_the_single_slash_absolute_form(
    workspace: str, build: Build, platform: Platform
) -> None:
    rendered = _rendered(build(workspace, platform))
    lists = _sandbox_lists(rendered)
    assert set(lists) == {"denyRead", "allowRead", "allowWrite", "denyWrite"}
    for entries in lists.values():
        assert entries == sorted(set(entries))
        for entry in entries:
            assert entry.startswith("/") and not entry.startswith("//")
            assert "~" not in entry and not entry.startswith("./")


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_permission_rules_use_the_double_slash_form_and_only_read_and_edit(
    workspace: str, build: Build, platform: Platform
) -> None:
    rendered = _rendered(build(workspace, platform))
    rules = _path_rules(rendered)
    assert rules
    for rule in rules:
        assert re.match(r"^(Read|Edit)\(//[^/]", rule), rule
        assert "~" not in rule
    for forbidden in ("Write(", "Grep(", "Glob(", "NotebookEdit("):
        assert not any(rule.startswith(forbidden) for rule in rules)


def test_tool_edit_denials_are_edit_rules_and_never_sandbox_entries(
    workspace: str, build: Build, isolated_home: Path
) -> None:
    profile = build(workspace)
    rendered = _rendered(profile)
    memory = os.path.realpath(isolated_home / ".claude" / "projects")
    git_dir = f"{workspace}/.git"
    rules = _path_rules(rendered)
    for path in (memory, git_dir):
        assert f"Edit(//{path[1:]})" in rules
        assert f"Edit(//{path[1:]}/**)" in rules
        assert not any(rule.startswith("Read(") and path in rule for rule in rules)
        for entries in _sandbox_lists(rendered).values():
            assert path not in entries


def test_wildcard_entries_get_one_rule_and_literals_get_two(workspace: str, build: Build) -> None:
    rules = _path_rules(_rendered(build(workspace)))
    assert f"Read(//{workspace[1:]}/secrets/**)" in rules
    assert f"Edit(//{workspace[1:]}/secrets/**)" in rules
    assert f"Read(//{workspace[1:]}/secrets/**/**)" not in rules
    assert f"Read(//{workspace[1:]}/.env)" in rules
    assert f"Read(//{workspace[1:]}/.env/**)" in rules


def test_network_section(workspace: str, build: Build) -> None:
    profile = build(workspace)
    rendered = _rendered(profile)
    network = rendered["sandbox"]["network"]
    assert network["allowedDomains"] == list(profile.intent.allowed_domains)
    assert network["allowedDomains"] == ["files.pythonhosted.org", "pypi.org"]
    assert network["deniedDomains"] == sorted(GITHUB_DENIED_DOMAINS)
    assert network["strictAllowlist"] is True
    assert rendered["permissions"]["allow"] == [
        "WebFetch(domain:files.pythonhosted.org)",
        "WebFetch(domain:pypi.org)",
    ]


def test_fetch_rule_drops_the_port(workspace: str, build: Build) -> None:
    manifest = _manifest(egress_allowlist=["pypi.org:443", "*.pythonhosted.org"])
    rendered = _rendered(build(workspace, manifest=manifest))
    assert rendered["permissions"]["allow"] == [
        "WebFetch(domain:*.pythonhosted.org)",
        "WebFetch(domain:pypi.org)",
    ]
    assert rendered["sandbox"]["network"]["allowedDomains"] == [
        "*.pythonhosted.org",
        "pypi.org:443",
    ]


def test_fixed_keys(workspace: str, build: Build) -> None:
    rendered = _rendered(build(workspace))
    sandbox = rendered["sandbox"]
    assert sandbox["enabled"] is True
    assert sandbox["failIfUnavailable"] is True
    assert sandbox["allowUnsandboxedCommands"] is False
    assert sandbox["autoAllowBashIfSandboxed"] is False
    permissions = rendered["permissions"]
    assert permissions["disableBypassPermissionsMode"] == "disable"
    assert permissions["blockReadsOutsideWorkingDirectories"] is True
    assert permissions["blockWritesOutsideWorkingDirectories"] is True
    assert rendered["autoMemoryEnabled"] is False
    for absent in ("excludedCommands", "additionalDirectories", "httpProxyPort"):
        assert absent not in json.dumps(rendered)


def test_credentials_second_layer(workspace: str, build: Build) -> None:
    rendered = _rendered(build(workspace))
    assert rendered["sandbox"]["credentials"]["envVars"] == [
        {"name": name, "mode": "deny"} for name in sorted(SESSION_DENIED_NAMES)
    ]


def test_the_unattended_variant_changes_three_keys_and_no_deny_rule_or_sandbox_list(
    workspace: str, build: Build
) -> None:
    profile = build(workspace)
    usual: dict[str, Any] = json.loads(settings_json(render_settings(profile)))
    changed: dict[str, Any] = json.loads(settings_json(render_settings(profile, unattended=True)))
    assert changed["sandbox"].pop("autoAllowBashIfSandboxed") is True
    assert usual["sandbox"].pop("autoAllowBashIfSandboxed") is False
    assert changed["permissions"].pop("defaultMode") == "acceptEdits"
    assert usual["permissions"].pop("defaultMode") == "default"
    added = set(changed["permissions"].pop("allow")) - set(usual["permissions"].pop("allow"))
    assert added == {"mcp__crossguard"}
    assert changed == usual


def test_probe_variant_auto_allows_bash_and_drops_only_the_read_deny_rules(
    workspace: str, build: Build
) -> None:
    profile = build(workspace)
    normal = _rendered(profile)
    probe = _rendered(profile, probe=True)
    assert probe["sandbox"]["autoAllowBashIfSandboxed"] is True
    assert normal["sandbox"]["autoAllowBashIfSandboxed"] is False
    # Claude Code applies a Read rule to a path named in a Bash command, so with these rules a
    # probe of a denied path never reaches the sandbox.
    denied = normal["permissions"]["deny"]
    assert any(rule.startswith("Read(") for rule in denied)
    assert probe["permissions"]["deny"] == [r for r in denied if not r.startswith("Read(")]
    assert probe["sandbox"]["filesystem"] == normal["sandbox"]["filesystem"]
    probe["sandbox"]["autoAllowBashIfSandboxed"] = False
    probe["permissions"]["deny"] = denied
    assert probe == normal


def test_hooks_seam(workspace: str, build: Build) -> None:
    profile = build(workspace)
    assert "hooks" not in _rendered(profile)
    hooks: dict[str, object] = {"PreToolUse": [{"matcher": "Bash", "hooks": []}]}
    assert json.loads(settings_json(render_settings(profile, hooks=hooks)))["hooks"] == hooks


def test_unknown_keys_are_refused(workspace: str, build: Build) -> None:
    data = _rendered(build(workspace))
    ClaudeSettings.model_validate(data)
    data["surprise"] = True
    with pytest.raises(ValidationError):
        ClaudeSettings.model_validate(data)
    nested = _rendered(build(workspace))
    nested["sandbox"]["filesystem"]["denyReed"] = []
    with pytest.raises(ValidationError):
        ClaudeSettings.model_validate(nested)


def test_size_cap() -> None:
    assert SETTINGS_MAX_BYTES == 2 * 1024 * 1024
    check_settings_size(b"x" * 10, limit=10)
    with pytest.raises(HarnessError) as caught:
        check_settings_size(b"x" * 11, limit=10)
    assert "11 bytes" in caught.value.message and "2 MiB" in caught.value.message


def test_digests_follow_intent_not_files(workspace: str, build: Build) -> None:
    first = compute_digests(build(workspace))
    assert compute_digests(build(workspace)) == first

    os.makedirs(f"{workspace}/sub", exist_ok=True)
    with open(f"{workspace}/sub/CLAUDE.md", "w", encoding="utf-8") as handle:
        handle.write("x\n")
    after_file = compute_digests(build(workspace))
    assert after_file.sandbox_digest == first.sandbox_digest
    assert after_file.expansion_digest != first.expansion_digest

    changed = compute_digests(
        build(workspace, manifest=_manifest(egress_allowlist=["pypi.org", "example.org"]))
    )
    assert changed.sandbox_digest != first.sandbox_digest

    narrow = compute_digests(build(workspace, manifest=_manifest(writable_paths=["src/**"])))
    assert narrow.sandbox_digest != first.sandbox_digest

    assert compute_digests(build(workspace, "linux")).sandbox_digest != first.sandbox_digest


def test_probe_flag_never_reaches_the_digest(workspace: str, build: Build) -> None:
    profile = build(workspace)
    before = compute_digests(profile)
    render_settings(profile, probe=True)
    assert compute_digests(profile) == before


def test_write_session_files(workspace: str, build: Build, harness_home: str) -> None:
    profile = build(workspace)
    session = create_session_dir(harness_home, "a" * 32)
    write_session_files(session, profile, include_probe_variant=False)
    assert not os.path.exists(session.probe_settings_path)
    for path in (session.settings_path, session.mcp_config_path):
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    with open(session.mcp_config_path, encoding="utf-8") as handle:
        assert json.load(handle) == {"mcpServers": {}}
    write_session_files(session, profile, include_probe_variant=True)
    assert stat.S_IMODE(os.stat(session.probe_settings_path).st_mode) == 0o600
    with open(session.settings_path, encoding="utf-8") as handle:
        assert json.load(handle) == _rendered(profile)


def _normalise(
    text: str, *, workspace: str, git_dir: str, user_home: str, harness_home: str
) -> dict[str, Any]:
    replacements = sorted(
        [
            (git_dir, "/<GIT_DIR>"),
            (workspace, "/<WORKSPACE>"),
            (harness_home, "/<HARNESS_HOME>"),
            (user_home, "/<USER_HOME>"),
        ],
        key=lambda pair: -len(pair[0]),
    )
    for real, placeholder in replacements:
        # Whole path segments only: the git directory is a string prefix of .github and .gitleaks.
        text = re.sub(re.escape(real) + r'(?=[/")]|$)', placeholder, text)

    def order(value: object) -> object:
        if isinstance(value, dict):
            mapping = cast("dict[str, object]", value)
            return {key: order(item) for key, item in mapping.items()}
        if isinstance(value, list):
            items = [order(item) for item in cast("list[object]", value)]
            return (
                sorted(cast("list[str]", items))
                if all(isinstance(i, str) for i in items)
                else items
            )
        return value

    return cast("dict[str, Any]", order(json.loads(text)))


def _golden(
    workspace: str, build: Build, platform: Platform, harness_home: str, user_home: str
) -> dict[str, Any]:
    profile = build(workspace, platform)
    return _normalise(
        settings_json(render_settings(profile)).decode("utf-8"),
        workspace=workspace,
        git_dir=profile.intent.git_dir,
        user_home=os.path.realpath(user_home),
        harness_home=harness_home,
    )


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_golden_settings(
    workspace: str, build: Build, platform: Platform, harness_home: str, isolated_home: Path
) -> None:
    expected = json.loads((GOLDEN / f"settings.{platform}.json").read_text(encoding="utf-8"))
    assert _golden(workspace, build, platform, harness_home, str(isolated_home)) == expected


def test_golden_files_hold_only_read_edit_and_webfetch_rules() -> None:
    for platform in ("darwin", "linux"):
        golden = json.loads((GOLDEN / f"settings.{platform}.json").read_text(encoding="utf-8"))
        rules = golden["permissions"]["deny"] + golden["permissions"]["allow"]
        assert rules
        for rule in rules:
            assert rule.split("(", 1)[0] in {"Read", "Edit", "WebFetch"}, rule
            if not rule.startswith("WebFetch("):
                assert rule.startswith(("Read(//<", "Edit(//<")), rule
        for entries in golden["sandbox"]["filesystem"].values():
            for entry in entries:
                # The root, and the two system paths that the profile above is built with.
                assert entry.startswith("/<") or entry in {"/", "/et[c]", "/usr"}, entry
                assert "~" not in entry
        assert golden["sandbox"]["network"]["strictAllowlist"] is True
        assert "*.githubusercontent.com" in golden["sandbox"]["network"]["deniedDomains"]


def test_golden_platforms_differ_where_the_platforms_differ() -> None:
    darwin = json.loads((GOLDEN / "settings.darwin.json").read_text(encoding="utf-8"))
    linux = json.loads((GOLDEN / "settings.linux.json").read_text(encoding="utf-8"))
    assert darwin != linux
    assert "/<WORKSPACE>/secrets/**" in darwin["sandbox"]["filesystem"]["denyRead"]
    assert "/<WORKSPACE>/secrets/**" not in linux["sandbox"]["filesystem"]["denyRead"]
    assert "/<WORKSPACE>/secrets" in linux["sandbox"]["filesystem"]["denyRead"]


def test_a_changed_list_of_system_paths_needs_a_new_init(
    workspace: str, build: Build, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``run`` compares this digest with the one ``init`` probed."""
    profile = build(workspace)
    before = compute_digests(profile).sandbox_digest
    longer = {**SYSTEM_READS, "darwin": (*SYSTEM_READS["darwin"], SystemRead("/x", "test"))}
    monkeypatch.setattr("crossguard_harness.settings.SYSTEM_READS", longer)
    assert compute_digests(profile).sandbox_digest != before
