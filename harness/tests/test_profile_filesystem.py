"""Filesystem rules of the sandbox profile, built for both platform strings on any host."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

import pytest
from pydantic import ValidationError

from crossguard_contracts import Manifest, match_path
from crossguard_harness.base import HarnessError
from crossguard_harness.gitsource import resolve_git_dirs
from crossguard_harness.paths import check_abs_glob, check_abs_path
from crossguard_harness.profile import (
    BUILTIN_TOOLCHAIN_DIRS,
    CREDENTIAL_STORE_PATHS,
    OS_FS,
    FsRuleKind,
    PermissionForm,
    Platform,
    ProfileInputs,
    RuleId,
    SandboxProfile,
    build_profile,
    discover_toolchain_dirs,
    may_be_advised,
    opened_directories,
    validate_toolchain_dirs,
    writable_directories,
)
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST

GitRunner = Callable[..., str]
Build = Callable[..., SandboxProfile]


def _manifest(writable_paths: list[str] | None = None, **updates: list[str]) -> Manifest:
    data = Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8")).model_dump(mode="json")
    if writable_paths is not None:
        data["agent"]["profiles"]["default"]["writable_paths"] = writable_paths
    data.update(updates)
    return Manifest.model_validate(data)


def _write(root: str | Path, relative: str, text: str = "x\n") -> str:
    path = os.path.join(str(root), relative)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


@pytest.fixture
def workspace(git_workspace: str) -> str:
    for relative in (".env", "secrets/key.txt", "CLAUDE.md", "docs/CLAUDE.md", "pyproject.toml"):
        _write(git_workspace, relative)
    _write(git_workspace, "src/a.py")
    return git_workspace


@pytest.fixture
def build(
    harness_home: str, isolated_home: Path, base_environ: dict[str, str]
) -> Callable[..., SandboxProfile]:
    def make(
        workspace: str,
        platform: Platform = "darwin",
        *,
        manifest: Manifest | None = None,
        toolchain: tuple[str, ...] = (),
        max_literals: int | None = None,
        account_home: str | None = None,
        system_reads: tuple[str, ...] = (),
        agent_temp: tuple[str, ...] = (),
    ) -> SandboxProfile:
        dirs = resolve_git_dirs(workspace, environ=base_environ)
        inputs = ProfileInputs(
            manifest=manifest or _manifest(),
            manifest_digest="0" * 64,
            profile_name="default",
            platform=platform,
            workspace_root=workspace,
            harness_home=harness_home,
            user_home=str(isolated_home),
            account_home=account_home,
            toolchain_dirs=toolchain,
            system_reads=system_reads,
            agent_temp=agent_temp,
            git_dir=dirs.git_dir,
            git_common_dir=dirs.common_dir,
        )
        if max_literals is None:
            return build_profile(inputs)
        return build_profile(inputs, max_literals=max_literals)

    return make


def _literals(profile: SandboxProfile, rule_id: RuleId) -> set[str]:
    found: set[str] = set()
    for expansion in profile.expansion.literals:
        if expansion.rule_id == rule_id:
            found.update(expansion.paths)
    return found


def _limit_patterns(profile: SandboxProfile, rule_id: RuleId) -> set[str]:
    return {
        item.pattern
        for item in profile.expansion.unenforced_for_new_files
        if item.rule_id == rule_id
    }


def _entries(profile: SandboxProfile, rule_id: RuleId) -> tuple[str, ...]:
    found = profile.rule(rule_id)
    assert found is not None
    return found.sandbox_entries


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_reads_are_denied_from_the_root_and_the_older_denies_stay_beside_it(
    workspace: str, build: Build, isolated_home: Path, harness_home: str, platform: Platform
) -> None:
    """The sandbox lets a deny below an allowed directory win only when it is an entry itself."""
    _write(isolated_home, ".ssh/id_dummy")
    profile = build(
        workspace, platform, system_reads=("/et[c]", "/usr"), agent_temp=("/usr/claude-*.sock",)
    )
    assert _entries(profile, RuleId.READ_DENY_OUTSIDE) == ("/",)
    denied = {
        entry
        for rule in profile.intent.fs_rules
        if rule.kind is FsRuleKind.READ_DENY
        for entry in profile.entries_for(rule.rule_id)
    }
    home = os.path.realpath(isolated_home)
    assert {"/", home, harness_home, f"{home}/.ssh", f"{workspace}/.env"} <= denied
    assert f"{workspace}/secrets" in denied
    assert profile.entries_for(RuleId.READ_ALLOW_SYSTEM) == ("/et[c]", "/usr")
    assert profile.entries_for(RuleId.READ_ALLOW_AGENT_TEMP) == ("/usr/claude-*.sock",)
    # Not in the intent: what exists on the machine is not what `run` compares with `init`.
    assert _entries(profile, RuleId.READ_ALLOW_SYSTEM) == ()
    opened = opened_directories(profile)
    assert "/usr" in opened and workspace in opened
    assert not [entry for entry in opened if set("*?[").intersection(entry)]


def test_a_temp_directory_that_reads_as_a_pattern_is_refused(workspace: str, build: Build) -> None:
    """``init`` and ``run`` turn this into a refusal."""
    with pytest.raises(ValidationError, match="agent_temp"):
        build(workspace, "linux", agent_temp=("/x/a[bc]d/claude-1",))


@pytest.mark.skipif(os.getuid() == 0, reason="root lists every directory")
@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_a_directory_of_the_workspace_that_cannot_be_listed_is_refused_by_name(
    workspace: str, build: Build, platform: Platform
) -> None:
    """Secret files may be in it, and a command could make it readable again."""
    closed = Path(workspace, "vault")
    closed.mkdir(mode=0o111)
    try:
        with pytest.raises(HarnessError, match="cannot be listed") as caught:
            build(workspace, platform)
        assert str(closed) in caught.value.message
        assert caught.value.remedy is not None
    finally:
        closed.chmod(0o755)


def test_where_a_command_may_write_is_known(workspace: str, build: Build, real_tmp: Path) -> None:
    temp = str(real_tmp / "claude-1")
    profile = build(workspace, "linux", agent_temp=(temp, str(real_tmp / "claude-http-*.sock")))
    assert set(writable_directories(profile)) == {workspace, temp}


def test_advice_for_a_toolchain_directory_stays_out_of_homes(real_tmp: Path) -> None:
    """The home of the user and of the account, what holds them, and what lies in them."""
    home, account, harness = (str(real_tmp / name) for name in ("u/me", "u/acct", "hh"))

    def allowed(directory: str) -> bool:
        return may_be_advised(directory, user_home=home, harness_home=harness, account_home=account)

    assert allowed(str(real_tmp / "opt/tool"))
    assert allowed(f"{home}/.cargo/tool")
    for directory in (
        home,
        account,
        str(real_tmp / "u"),
        f"{home}/Documents",
        f"{home}/.ssh",
        f"{account}/apps/x",
        harness,
        f"{harness}/x",
        os.path.realpath("/etc"),
        "/",
        "/opt/a\nb",
        "/opt/\u202eb",
        "/opt/" + "x" * 400,
        "/opt/a*b",
    ):
        assert not allowed(directory), directory


def test_darwin_secret_and_protected_rules(workspace: str, build: Build) -> None:
    profile = build(workspace, "darwin")
    assert _entries(profile, RuleId.READ_DENY_SECRET_PATHS) == (
        f"{workspace}/.env",
        f"{workspace}/secrets/**",
    )
    assert _literals(profile, RuleId.READ_DENY_SECRET_PATHS) == {
        f"{workspace}/.env",
        f"{workspace}/secrets",
    }
    protected = _literals(profile, RuleId.WRITE_DENY_PROTECTED_FILES)
    for relative in ("CLAUDE.md", "docs/CLAUDE.md", "pyproject.toml", "security-arch.yaml"):
        assert f"{workspace}/{relative}" in protected
    assert profile.expansion.unenforced_for_new_files == ()


def test_linux_manifest_globs_become_literals_and_named_limitations(
    workspace: str, build: Build
) -> None:
    profile = build(workspace, "linux")
    for rule_id in (
        RuleId.READ_DENY_SECRET_PATHS,
        RuleId.WRITE_DENY_SECRET_PATHS,
        RuleId.WRITE_DENY_PROTECTED_FILES,
    ):
        assert _entries(profile, rule_id) == ()
    assert _literals(profile, RuleId.READ_DENY_SECRET_PATHS) == {
        f"{workspace}/.env",
        f"{workspace}/secrets",
    }
    # secrets/** over an existing directory is covered by the directory itself
    assert _limit_patterns(profile, RuleId.READ_DENY_SECRET_PATHS) == {".env"}
    manifest = _manifest()
    expected = {
        pattern
        for pattern in manifest.effective_protected_files()
        if not (pattern.endswith("/**") and os.path.isdir(f"{workspace}/{pattern[:-3]}"))
    }
    assert _limit_patterns(profile, RuleId.WRITE_DENY_PROTECTED_FILES) == expected
    assert ".github/workflows/**" in expected
    assert "docs/CODEOWNERS" in expected


def test_linux_missing_candidates_are_limitations_and_existing_ones_literals(
    workspace: str, build: Build, isolated_home: Path
) -> None:
    ssh = isolated_home / ".ssh"
    ssh.mkdir()
    profile = build(workspace, "linux")
    stores = RuleId.READ_DENY_CREDENTIAL_STORES
    assert _entries(profile, stores) == ()
    assert _literals(profile, stores) == {os.path.realpath(ssh)}
    missing = {
        os.path.realpath(os.path.join(isolated_home, name))
        for name in CREDENTIAL_STORE_PATHS
        if name != ".ssh"
    }
    assert {
        item.pattern
        for item in profile.expansion.unenforced_for_new_files
        if item.rule_id == stores
    } == missing
    reasons = {
        item.reason for item in profile.expansion.unenforced_for_new_files if item.rule_id == stores
    }
    assert reasons == {"linux: a deny for a path that does not exist yet hides nothing"}
    hooks = _literals(profile, RuleId.WRITE_DENY_GIT_HOOKS)
    config = _literals(profile, RuleId.WRITE_DENY_GIT_CONFIG)
    assert hooks == {f"{workspace}/.git/hooks"}
    assert f"{workspace}/.git/config" in config
    assert f"{workspace}/.git/config.worktree" in _limit_patterns(
        profile, RuleId.WRITE_DENY_GIT_CONFIG
    )


def test_darwin_credential_stores_list_every_candidate(
    workspace: str, build: Build, isolated_home: Path
) -> None:
    profile = build(workspace, "darwin")
    expected = tuple(
        sorted(
            os.path.realpath(os.path.join(isolated_home, name)) for name in CREDENTIAL_STORE_PATHS
        )
    )
    assert _entries(profile, RuleId.READ_DENY_CREDENTIAL_STORES) == expected
    assert len(expected) == 8


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_the_home_of_the_account_is_covered_when_home_points_elsewhere(
    workspace: str, build: Build, real_tmp: Path, platform: Platform
) -> None:
    """A run with a throwaway HOME: the token file of the account lies outside that home."""
    account = real_tmp / "account"
    directory = os.path.dirname(_write(account, ".config/crossguard/claude-token"))
    _write(account, ".ssh/id_dummy")
    without = build(workspace, platform)
    assert directory not in _literals(without, RuleId.READ_DENY_CREDENTIAL_STORES)
    profile = build(workspace, platform, account_home=str(account))
    literals = _literals(profile, RuleId.READ_DENY_CREDENTIAL_STORES)
    assert {directory, str(account / ".ssh")} <= literals
    stores = profile.rule(RuleId.READ_DENY_CREDENTIAL_STORES)
    assert stores is not None
    assert stores.permission is PermissionForm.READ_EDIT


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_the_home_of_the_account_is_denied_itself(
    workspace: str, build: Build, real_tmp: Path, isolated_home: Path, platform: Platform
) -> None:
    """It may lie below an allowed directory, where the deny of ``/`` does not hold."""
    account = str(real_tmp / "account")
    os.mkdir(account)
    home = os.path.realpath(isolated_home)
    assert _entries(build(workspace, platform), RuleId.READ_DENY_HOME) == (home,)
    for same in (home, "/"):
        profile = build(workspace, platform, account_home=same)
        assert _entries(profile, RuleId.READ_DENY_HOME) == (home,)
    profile = build(workspace, platform, account_home=account)
    assert set(_entries(profile, RuleId.READ_DENY_HOME)) == {home, account}


def test_a_toolchain_directory_that_opens_the_settings_or_logs_of_the_system_is_refused(
    isolated_home: Path, harness_home: str
) -> None:
    for directory in ("/etc", "/var/log", "/var"):
        real = os.path.realpath(directory)
        with pytest.raises(HarnessError, match="holds more than programs") as caught:
            validate_toolchain_dirs(
                (real,), user_home=str(isolated_home), harness_home=harness_home
            )
        assert real in caught.value.message
    below = os.path.realpath("/etc") + "/some-tool"
    validate_toolchain_dirs((below,), user_home=str(isolated_home), harness_home=harness_home)


def test_a_toolchain_directory_must_not_uncover_the_home_of_the_account(
    isolated_home: Path, harness_home: str, real_tmp: Path
) -> None:
    account = real_tmp / "account"
    _write(account, ".config/crossguard/claude-token")
    for directory in (account, account / ".config", account / ".config" / "crossguard"):
        with pytest.raises(HarnessError):
            validate_toolchain_dirs(
                (str(directory),),
                user_home=str(isolated_home),
                harness_home=harness_home,
                account_home=str(account),
            )


def test_symlinked_secret_is_denied_at_its_target(
    workspace: str, build: Build, real_tmp: Path
) -> None:
    outside = _write(real_tmp / "outside", "token.txt")
    os.unlink(f"{workspace}/.env")
    os.symlink(outside, f"{workspace}/.env")
    for platform in ("darwin", "linux"):
        profile = build(workspace, platform)  # type: ignore[arg-type]
        literals = _literals(profile, RuleId.READ_DENY_SECRET_PATHS)
        assert os.path.realpath(outside) in literals
        assert f"{workspace}/.env" not in literals
        assert f"{workspace}/.env" not in _entries(profile, RuleId.READ_DENY_SECRET_PATHS)


def test_symlinked_secrets_directory_is_denied_at_its_target(
    workspace: str, build: Build, real_tmp: Path
) -> None:
    target = real_tmp / "elsewhere"
    target.mkdir()
    _write(target, "k.txt")
    for child in Path(workspace, "secrets").iterdir():
        child.unlink()
    os.rmdir(f"{workspace}/secrets")
    os.symlink(target, f"{workspace}/secrets")
    profile = build(workspace, "darwin")
    literals = _literals(profile, RuleId.READ_DENY_SECRET_PATHS)
    assert os.path.realpath(target) in literals
    assert f"{workspace}/secrets" not in literals


@pytest.mark.parametrize("entries", [["."], ["**"], ["./"], ["src/**", "."]])
def test_whole_workspace_writable_adds_no_write_denial(
    workspace: str, build: Build, entries: list[str]
) -> None:
    profile = build(workspace, "darwin", manifest=_manifest(writable_paths=entries))
    assert profile.rule(RuleId.WRITE_DENY_OUTSIDE_WRITABLE) is None
    assert _literals(profile, RuleId.WRITE_DENY_OUTSIDE_WRITABLE) == set()


def test_narrow_writable_paths_deny_the_complement(workspace: str, build: Build) -> None:
    profile = build(workspace, "darwin", manifest=_manifest(writable_paths=["src/**"]))
    rule = profile.rule(RuleId.WRITE_DENY_OUTSIDE_WRITABLE)
    assert rule is not None
    assert rule.origin == "agent.profiles.default.writable_paths: src/**"
    assert rule.patterns == () and rule.sandbox_entries == ()
    denied = _literals(profile, RuleId.WRITE_DENY_OUTSIDE_WRITABLE)
    assert f"{workspace}/docs" in denied
    assert f"{workspace}/pyproject.toml" in denied
    assert f"{workspace}/secrets" in denied
    assert f"{workspace}/src" not in denied
    assert f"{workspace}/src/a.py" not in denied
    assert not any(path == f"{workspace}/.git" or "/.git/" in path for path in denied)
    assert _limit_patterns(profile, RuleId.WRITE_DENY_OUTSIDE_WRITABLE) == {".", "src"}


def test_writable_paths_are_listed_inside_the_intent_origin(workspace: str, build: Build) -> None:
    first = build(workspace, "darwin", manifest=_manifest(writable_paths=["./src/**", "docs/*.md"]))
    rule = first.rule(RuleId.WRITE_DENY_OUTSIDE_WRITABLE)
    assert rule is not None
    assert rule.origin == "agent.profiles.default.writable_paths: docs/*.md, src/**"


def test_writable_path_naming_a_directory_is_refused(workspace: str, build: Build) -> None:
    with pytest.raises(HarnessError) as caught:
        build(workspace, "darwin", manifest=_manifest(writable_paths=["src"]))
    assert "src" in caught.value.message
    assert caught.value.remedy is not None and "src/**" in caught.value.remedy


def test_writable_path_that_is_not_a_glob_is_refused_by_name(workspace: str, build: Build) -> None:
    with pytest.raises(HarnessError) as caught:
        build(workspace, "darwin", manifest=_manifest(writable_paths=["a//b"]))
    assert "a//b" in caught.value.message


def test_plain_clone_git_rules(workspace: str, build: Build) -> None:
    profile = build(workspace, "darwin")
    assert _entries(profile, RuleId.READ_ALLOW_GIT_DIRS) == ()
    assert _entries(profile, RuleId.WRITE_ALLOW_GIT_DIRS) == ()
    assert _entries(profile, RuleId.WRITE_DENY_GIT_HOOKS) == (f"{workspace}/.git/hooks",)
    config = _entries(profile, RuleId.WRITE_DENY_GIT_CONFIG)
    assert f"{workspace}/.git/config" in config
    assert f"{workspace}/.git/config.worktree" in config
    assert _entries(profile, RuleId.EDIT_DENY_GIT) == (f"{workspace}/.git",)


def test_linked_worktree_git_rules(
    workspace: str, build: Build, git: GitRunner, real_tmp: Path
) -> None:
    linked = str(real_tmp / "linked")
    git(workspace, "worktree", "add", linked, "-b", "wt")
    dirs = resolve_git_dirs(linked, environ={"PATH": os.environ["PATH"]})
    assert dirs.git_dir != dirs.common_dir
    profile = build(os.path.realpath(linked), "darwin")
    both = tuple(sorted({dirs.git_dir, dirs.common_dir}))
    assert _entries(profile, RuleId.READ_ALLOW_GIT_DIRS) == both
    assert _entries(profile, RuleId.WRITE_ALLOW_GIT_DIRS) == both
    hooks = _entries(profile, RuleId.WRITE_DENY_GIT_HOOKS)
    assert f"{dirs.common_dir}/hooks" in hooks and f"{dirs.git_dir}/hooks" in hooks
    config = _entries(profile, RuleId.WRITE_DENY_GIT_CONFIG)
    assert f"{dirs.common_dir}/config" in config
    assert f"{dirs.common_dir}/config.worktree" in config
    assert f"{dirs.git_dir}/config.worktree" in config
    edit = _entries(profile, RuleId.EDIT_DENY_GIT)
    assert set(edit) == {f"{os.path.realpath(linked)}/.git", dirs.git_dir, dirs.common_dir}


def test_claude_memory_directory_is_an_edit_denial(
    workspace: str, build: Build, isolated_home: Path
) -> None:
    profile = build(workspace, "darwin")
    assert _entries(profile, RuleId.EDIT_DENY_CLAUDE_MEMORY) == (
        os.path.realpath(isolated_home / ".claude" / "projects"),
    )


def test_git_config_files_are_read_allowed(
    workspace: str, build: Build, isolated_home: Path
) -> None:
    _write(isolated_home, ".gitconfig")
    darwin = build(workspace, "darwin")
    assert f"{os.path.realpath(isolated_home)}/.gitconfig" in _entries(
        darwin, RuleId.READ_ALLOW_GIT_CONFIG
    )
    linux = build(workspace, "linux")
    assert _entries(linux, RuleId.READ_ALLOW_GIT_CONFIG) == ()
    assert _literals(linux, RuleId.READ_ALLOW_GIT_CONFIG) == {
        f"{os.path.realpath(isolated_home)}/.gitconfig"
    }
    assert _limit_patterns(linux, RuleId.READ_ALLOW_GIT_CONFIG) == set()


def test_discover_toolchain_dirs(isolated_home: Path, real_tmp: Path) -> None:
    (isolated_home / ".cargo").mkdir()
    (isolated_home / ".local" / "bin").mkdir(parents=True)
    extra = real_tmp / "tools"
    extra.mkdir()
    found = discover_toolchain_dirs(user_home=str(isolated_home), extra=[str(extra)], fs=OS_FS)
    assert found == tuple(
        sorted(
            [
                os.path.realpath(isolated_home / ".cargo"),
                os.path.realpath(isolated_home / ".local" / "bin"),
                os.path.realpath(extra),
            ]
        )
    )
    assert ".cargo" in BUILTIN_TOOLCHAIN_DIRS
    with pytest.raises(HarnessError) as caught:
        discover_toolchain_dirs(
            user_home=str(isolated_home), extra=[str(real_tmp / "missing")], fs=OS_FS
        )
    assert "missing" in caught.value.message


def test_validate_toolchain_dirs_refusals(
    isolated_home: Path, harness_home: str, real_tmp: Path
) -> None:
    home = os.path.realpath(isolated_home)
    inside_home = _write(isolated_home, ".cargo/bin/x")
    validate_toolchain_dirs(
        (os.path.dirname(inside_home),), user_home=home, harness_home=harness_home
    )
    bad: list[str] = [
        home,
        os.path.dirname(harness_home),
        os.path.join(harness_home, "sessions"),
        os.path.join(home, ".ssh"),
        os.path.join(home, ".ssh", "keys"),
        os.path.join(home, ".config"),
        os.path.join(home, ".config", "gh"),
        os.path.join(home, ".claude"),
        os.path.join(home, ".claude", "projects"),
    ]
    for directory in bad:
        with pytest.raises(HarnessError) as caught:
            validate_toolchain_dirs((directory,), user_home=home, harness_home=harness_home)
        assert directory in caught.value.message


def test_literal_cap_names_count_limit_and_rule(workspace: str, build: Build) -> None:
    for index in range(5):
        _write(workspace, f"extra/c{index}/CLAUDE.md")
    with pytest.raises(HarnessError) as caught:
        build(workspace, "darwin", max_literals=3)
    message = caught.value.message
    assert "literal paths would be emitted" in message
    assert "the limit is 3" in message
    assert RuleId.WRITE_DENY_PROTECTED_FILES.value in message


def test_build_is_deterministic_sorted_and_valid(workspace: str, build: Build) -> None:
    for platform in ("darwin", "linux"):
        first = build(workspace, platform)  # type: ignore[arg-type]
        second = build(workspace, platform)  # type: ignore[arg-type]
        assert first == second
        assert [rule.rule_id.value for rule in first.intent.fs_rules] == sorted(
            rule.rule_id.value for rule in first.intent.fs_rules
        )
        assert {rule.rule_id for rule in first.intent.fs_rules} == set(RuleId) - {
            RuleId.WRITE_DENY_OUTSIDE_WRITABLE
        }
        narrow = build(workspace, platform, manifest=_manifest(writable_paths=["src/**"]))  # type: ignore[arg-type]
        assert {rule.rule_id for rule in narrow.intent.fs_rules} == set(RuleId)
        for rule in first.intent.fs_rules:
            for values in (rule.patterns, rule.sandbox_entries):
                assert list(values) == sorted(set(values))
                for value in values:
                    check_abs_glob(value)
        for expansion in first.expansion.literals:
            assert list(expansion.paths) == sorted(set(expansion.paths))
            for path in expansion.paths:
                check_abs_path(path)


def test_matched_entry_with_pattern_or_control_character_is_refused(
    workspace: str, build: Build
) -> None:
    manifest = _manifest(secret_paths=["keys/*"])
    for name in ("a*b", "line\nbreak", "br[ac]ket"):
        directory = Path(workspace, "keys")
        directory.mkdir(exist_ok=True)
        (directory / name).write_text("x", encoding="utf-8")
        with pytest.raises(HarnessError) as caught:
            build(workspace, "darwin", manifest=manifest)
        assert repr(f"{workspace}/keys/{name}") in caught.value.message
        (directory / name).unlink()


def test_match_path_never_sees_dot_empty_or_absolute(
    workspace: str, build: Build, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str] = []

    def guarded(pattern: str, path: str) -> bool:
        assert path not in ("", ".") and not path.startswith("/")
        assert pattern not in ("", ".") and not pattern.startswith("/")
        seen.append(path)
        return match_path(pattern, path)

    monkeypatch.setattr("crossguard_harness.profile.match_path", guarded)
    build(workspace, "darwin")
    build(workspace, "linux", manifest=_manifest(writable_paths=["src/**", "./docs/*.md"]))
    assert seen
