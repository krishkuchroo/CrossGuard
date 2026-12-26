"""Path validation, harness-home resolution and refusal rules."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from crossguard_harness.base import HarnessError
from crossguard_harness.paths import (
    agent_temp_dir,
    check_abs_glob,
    check_abs_path,
    check_workspace_root,
    ensure_private_dir,
    find_executable,
    is_within,
    refuse_unsafe_home,
    resolve_harness_home,
    temp_roots,
    write_private_file,
)


@pytest.mark.parametrize(
    "bad",
    [
        "rel/x",
        "/a/../b",
        "/a/*",
        "/a/?",
        "/a/[b]",
        "/a/{b}",
        "/a\\b",
        "/a\nb",
        "/a\x01b",
    ],
)
def test_check_abs_path_refuses(bad: str) -> None:
    with pytest.raises(ValueError):
        check_abs_path(bad)


def test_check_abs_path_refuses_a_relative_path_by_name() -> None:
    with pytest.raises(ValueError, match="absolute"):
        check_abs_path("secrets/.env")


def test_check_abs_path_accepts_missing_and_resolved_paths(real_tmp: Path) -> None:
    assert check_abs_path(str(real_tmp / "missing")) == str(real_tmp / "missing")
    assert check_abs_path(str(real_tmp)) == str(real_tmp)


def test_check_abs_path_refuses_an_existing_symlink(real_tmp: Path) -> None:
    (real_tmp / "target").mkdir()
    os.symlink(real_tmp / "target", real_tmp / "link")
    with pytest.raises(ValueError, match="symlink"):
        check_abs_path(str(real_tmp / "link"))


def test_check_abs_path_refuses_a_path_through_a_symlinked_workspace(real_tmp: Path) -> None:
    (real_tmp / "real-ws").mkdir()
    os.symlink(real_tmp / "real-ws", real_tmp / "ws-link")
    with pytest.raises(ValueError, match="symlink"):
        check_abs_path(str(real_tmp / "ws-link" / "file"))


def test_tmp_symlink_is_refused_where_the_platform_has_one() -> None:
    if os.path.realpath("/tmp") == "/tmp":
        pytest.skip("/tmp is not a symlink on this platform")
    with pytest.raises(ValueError):
        check_abs_path("/tmp")


def test_check_abs_glob_accepts_resolved_globs(real_tmp: Path) -> None:
    (real_tmp / "secrets").mkdir()
    for good in (f"{real_tmp}/**/CLAUDE.md", f"{real_tmp}/secrets/**"):
        assert check_abs_glob(good) == good


@pytest.mark.parametrize("bad", ["rel/**/x", "/a/../**", "/a/[x]/**", "/a/{x}/**", "/a\\b/**"])
def test_check_abs_glob_refuses(bad: str) -> None:
    with pytest.raises(ValueError):
        check_abs_glob(bad)


def test_check_abs_glob_refuses_a_symlinked_prefix(real_tmp: Path) -> None:
    (real_tmp / "target").mkdir()
    os.symlink(real_tmp / "target", real_tmp / "link")
    with pytest.raises(ValueError, match="symlink"):
        check_abs_glob(f"{real_tmp}/link/**")


def test_resolve_harness_home_precedence(real_tmp: Path) -> None:
    user = str(real_tmp / "u")
    explicit = str(real_tmp / "explicit")
    env_home = str(real_tmp / "fromenv")
    environ = {"CROSSGUARD_HOME": env_home}
    assert resolve_harness_home(explicit=explicit, environ=environ, user_home=user) == explicit
    assert resolve_harness_home(explicit=None, environ=environ, user_home=user) == env_home
    assert resolve_harness_home(explicit=None, environ={}, user_home=user) == os.path.join(
        user, ".config", "crossguard"
    )


def test_resolve_harness_home_refuses_a_relative_environment_value(real_tmp: Path) -> None:
    with pytest.raises(HarnessError, match="absolute"):
        resolve_harness_home(
            explicit=None, environ={"CROSSGUARD_HOME": "relative/home"}, user_home=str(real_tmp)
        )


def test_resolve_harness_home_returns_the_target_of_a_symlink(real_tmp: Path) -> None:
    (real_tmp / "real-home").mkdir()
    os.symlink(real_tmp / "real-home", real_tmp / "home-link")
    got = resolve_harness_home(
        explicit=str(real_tmp / "home-link"), environ={}, user_home=str(real_tmp)
    )
    assert got == str(real_tmp / "real-home")


def _refuse(home: Path, workspace: Path, user_home: Path, *, allow_temp_home: bool = False) -> None:
    refuse_unsafe_home(
        str(home),
        workspace=str(workspace),
        user_home=str(user_home),
        environ={},
        allow_temp_home=allow_temp_home,
    )


def test_refuse_unsafe_home_inside_workspace(real_tmp: Path) -> None:
    ws = real_tmp / "ws"
    (ws / "h").mkdir(parents=True)
    with pytest.raises(HarnessError, match="inside the workspace") as caught:
        _refuse(ws / "h", ws, real_tmp / "u", allow_temp_home=True)
    assert caught.value.remedy is not None
    assert "CROSSGUARD_HOME" in caught.value.remedy


def test_refuse_unsafe_home_workspace_inside_home(real_tmp: Path) -> None:
    home = real_tmp / "h"
    (home / "ws").mkdir(parents=True)
    with pytest.raises(HarnessError):
        _refuse(home, home / "ws", real_tmp / "u", allow_temp_home=True)


def test_refuse_unsafe_home_equal_to_workspace(real_tmp: Path) -> None:
    with pytest.raises(HarnessError):
        _refuse(real_tmp, real_tmp, real_tmp / "u", allow_temp_home=True)


def test_refuse_unsafe_home_in_temp_unless_allowed(real_tmp: Path) -> None:
    user = Path("/nonexistent-user-home")
    home = real_tmp / "home-in-temp"
    ws = Path("/nonexistent-workspace")
    if not any(is_within(str(home), root) for root in temp_roots({})):
        pytest.skip("the test temp directory is not under a known temp root")
    with pytest.raises(HarnessError, match="temp"):
        _refuse(home, ws, user)
    _refuse(home, ws, user, allow_temp_home=True)


def test_refuse_unsafe_home_inside_dot_claude_even_when_temp_allowed(real_tmp: Path) -> None:
    user = real_tmp / "u"
    (user / ".claude").mkdir(parents=True)
    with pytest.raises(HarnessError, match=r"\.claude"):
        _refuse(user / ".claude" / "x", real_tmp / "ws", user, allow_temp_home=True)


def test_refuse_unsafe_home_accepts_a_separate_home(real_tmp: Path) -> None:
    user = Path("/nonexistent-user-home")
    refuse_unsafe_home(
        "/nonexistent-home-dir/crossguard",
        workspace="/nonexistent-workspace",
        user_home=str(user),
        environ={},
        allow_temp_home=False,
    )


def test_temp_roots_include_tmpdir(real_tmp: Path) -> None:
    roots = temp_roots({"TMPDIR": str(real_tmp)})
    assert str(real_tmp) in roots
    assert "/tmp" in roots


@pytest.mark.parametrize("bad", ["/", "/ws*", "/ws?x", "/w[s]", "/w{s}", "/w\\s"])
def test_check_workspace_root_refuses(bad: str, real_tmp: Path) -> None:
    with pytest.raises(HarnessError):
        check_workspace_root(bad, user_home=str(real_tmp))


def test_check_workspace_root_refuses_the_user_home(real_tmp: Path) -> None:
    with pytest.raises(HarnessError, match="home"):
        check_workspace_root(str(real_tmp), user_home=str(real_tmp))


def test_check_workspace_root_accepts_a_project_directory(real_tmp: Path) -> None:
    assert check_workspace_root(str(real_tmp / "proj"), user_home=str(real_tmp)) == str(
        real_tmp / "proj"
    )


def test_ensure_private_dir_sets_0700_under_a_loose_umask(real_tmp: Path) -> None:
    old = os.umask(0o022)
    try:
        path = ensure_private_dir(str(real_tmp / "a"))
    finally:
        os.umask(old)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o700


def test_ensure_private_dir_tightens_an_existing_directory(real_tmp: Path) -> None:
    target = real_tmp / "loose"
    target.mkdir()
    target.chmod(0o755)
    ensure_private_dir(str(target))
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o700


def test_ensure_private_dir_refuses_a_symlink(real_tmp: Path) -> None:
    (real_tmp / "t").mkdir()
    os.symlink(real_tmp / "t", real_tmp / "l")
    with pytest.raises(HarnessError, match="symlink"):
        ensure_private_dir(str(real_tmp / "l"))


def test_write_private_file_mode_and_replace(real_tmp: Path) -> None:
    target = real_tmp / "f.json"
    write_private_file(str(target), b"one")
    write_private_file(str(target), b"two")
    assert target.read_bytes() == b"two"
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o600
    assert not (real_tmp / "f.json.tmp").exists()


def test_write_private_file_refuses_a_symlink_target(real_tmp: Path) -> None:
    (real_tmp / "victim").write_bytes(b"keep")
    os.symlink(real_tmp / "victim", real_tmp / "f.json")
    with pytest.raises(HarnessError, match="symlink"):
        write_private_file(str(real_tmp / "f.json"), b"x")
    assert (real_tmp / "victim").read_bytes() == b"keep"


def test_write_private_file_replaces_a_stale_temp_file(real_tmp: Path) -> None:
    (real_tmp / "f.json.tmp").write_bytes(b"stale")
    write_private_file(str(real_tmp / "f.json"), b"fresh")
    assert (real_tmp / "f.json").read_bytes() == b"fresh"


def _make_exe(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n", encoding="utf-8")
    path.chmod(0o755)


def test_find_executable_skips_unsafe_entries(real_tmp: Path) -> None:
    workspace = real_tmp / "ws"
    _make_exe(workspace / "bin" / "tool")
    _make_exe(real_tmp / "good" / "tool")
    path_env = os.pathsep.join(
        ["", ".", "relative/bin", str(workspace / "bin"), str(real_tmp / "good")]
    )
    assert find_executable("tool", path_env=path_env, workspace=str(workspace)) == str(
        real_tmp / "good" / "tool"
    )


def test_find_executable_returns_the_realpath(real_tmp: Path) -> None:
    _make_exe(real_tmp / "real" / "tool")
    (real_tmp / "bin").mkdir()
    os.symlink(real_tmp / "real" / "tool", real_tmp / "bin" / "tool")
    got = find_executable("tool", path_env=str(real_tmp / "bin"), workspace=str(real_tmp / "ws"))
    assert got == str(real_tmp / "real" / "tool")


def test_find_executable_returns_none_when_absent(real_tmp: Path) -> None:
    assert find_executable("nope", path_env=str(real_tmp), workspace=str(real_tmp / "ws")) is None


def test_the_directory_of_the_agent_is_known_only_through_tmpdir(real_tmp: Path) -> None:
    link = real_tmp / "link"
    link.symlink_to(real_tmp)
    wanted = f"{real_tmp}/claude-{os.getuid()}"
    assert agent_temp_dir({"TMPDIR": str(link)}) == wanted
    assert agent_temp_dir({}) is None
    assert agent_temp_dir({"TMPDIR": str(real_tmp), "CLAUDE_CODE_TMPDIR": "/x"}) is None
