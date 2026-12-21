"""Locating Claude Code and checking its version, against stub executables only."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

import pytest

from crossguard_harness.base import HarnessError
from crossguard_harness.claude import (
    MIN_CLAUDE_VERSION,
    ClaudeBinary,
    check_version_floor,
    find_claude,
    locate_claude,
    read_claude_version,
)

StubFactory = Callable[..., Path]


@pytest.fixture
def workspace(real_tmp: Path) -> str:
    path = real_tmp / "ws"
    path.mkdir()
    return str(path)


def _script(directory: Path, name: str, body: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / name
    script.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    script.chmod(0o755)
    return script


def test_find_claude_returns_the_realpath_of_the_first_trusted_entry(
    make_stub_claude: StubFactory, workspace: str
) -> None:
    stub = make_stub_claude()
    link_dir = Path(workspace).parent / "links"
    link_dir.mkdir()
    (link_dir / "claude").symlink_to(stub)
    environ = {"PATH": f"{link_dir}{os.pathsep}{stub.parent}"}
    assert find_claude(environ=environ, workspace=workspace) == os.path.realpath(stub)


@pytest.mark.parametrize("entry", ["", ".", "bin", "./bin", "../bin"])
def test_find_claude_ignores_empty_dot_and_relative_entries(
    make_stub_claude: StubFactory,
    workspace: str,
    monkeypatch: pytest.MonkeyPatch,
    entry: str,
) -> None:
    stub = make_stub_claude()
    # The stub is reachable through the relative entry when the cwd is its parent.
    monkeypatch.chdir(stub.parent if entry in ("", ".") else stub.parent.parent)
    with pytest.raises(HarnessError) as caught:
        find_claude(environ={"PATH": entry}, workspace=workspace)
    assert caught.value.remedy is not None
    assert "absolute entry outside the workspace" in caught.value.remedy


def test_find_claude_ignores_an_entry_inside_the_workspace(workspace: str) -> None:
    inside = Path(workspace) / "node_modules" / ".bin"
    _script(inside, "claude", "exit 0")
    with pytest.raises(HarnessError):
        find_claude(environ={"PATH": str(inside)}, workspace=workspace)


def test_find_claude_skips_the_workspace_entry_and_finds_the_trusted_one(
    make_stub_claude: StubFactory, workspace: str
) -> None:
    inside = Path(workspace) / "bin"
    _script(inside, "claude", "exit 0")
    stub = make_stub_claude()
    environ = {"PATH": f"{inside}{os.pathsep}{stub.parent}"}
    assert find_claude(environ=environ, workspace=workspace) == os.path.realpath(stub)


def test_find_claude_with_no_path_is_a_refusal(workspace: str) -> None:
    with pytest.raises(HarnessError):
        find_claude(environ={}, workspace=workspace)


def test_read_claude_version_parses_the_stub_output(
    make_stub_claude: StubFactory, base_environ: dict[str, str]
) -> None:
    stub = make_stub_claude("2.1.353 (Claude Code)")
    assert read_claude_version(str(stub), environ=base_environ) == (2, 1, 353)


def test_read_claude_version_refuses_garbage(
    make_stub_claude: StubFactory, base_environ: dict[str, str]
) -> None:
    stub = make_stub_claude("garbage")
    with pytest.raises(HarnessError):
        read_claude_version(str(stub), environ=base_environ)


def test_read_claude_version_names_the_timeout(
    real_tmp: Path, base_environ: dict[str, str]
) -> None:
    slow = _script(real_tmp / "slow", "claude", "exec sleep 5")
    with pytest.raises(HarnessError) as caught:
        read_claude_version(str(slow), environ=base_environ, timeout_s=0.3)
    assert "timed out" in caught.value.message


def test_read_claude_version_refuses_a_failing_executable(
    real_tmp: Path, base_environ: dict[str, str]
) -> None:
    broken = _script(real_tmp / "broken", "claude", "echo oops >&2\nexit 3")
    with pytest.raises(HarnessError):
        read_claude_version(str(broken), environ=base_environ)


def test_read_claude_version_runs_with_a_minimal_environment(
    real_tmp: Path, base_environ: dict[str, str]
) -> None:
    seen = real_tmp / "seen"
    probe = _script(
        real_tmp / "probe",
        "claude",
        f"env > '{seen}'\necho '2.1.400 (Claude Code)'",
    )
    environ = {**base_environ, "GITHUB_TOKEN": "x" * 8, "ANTHROPIC_API_KEY": "y" * 8}
    read_claude_version(str(probe), environ=environ)
    names = {line.split("=", 1)[0] for line in seen.read_text(encoding="utf-8").splitlines()}
    assert "GITHUB_TOKEN" not in names
    assert "ANTHROPIC_API_KEY" not in names
    assert {"PATH", "HOME"} <= names


def test_version_floor_refuses_below_and_accepts_at_and_above() -> None:
    assert MIN_CLAUDE_VERSION == (2, 1, 314)
    with pytest.raises(HarnessError) as caught:
        check_version_floor((2, 1, 313))
    assert "2.1.314" in caught.value.message
    assert caught.value.remedy is not None
    assert "crossguard harness init" in caught.value.remedy
    check_version_floor((2, 1, 314))
    check_version_floor((2, 2, 0))
    check_version_floor((3, 0, 0))


def test_locate_claude_returns_binary_and_applies_the_floor(
    make_stub_claude: StubFactory, workspace: str
) -> None:
    stub = make_stub_claude("2.1.353 (Claude Code)")
    environ = {"PATH": str(stub.parent), "HOME": str(stub.parent)}
    found = locate_claude(environ, workspace)
    assert found == ClaudeBinary(path=os.path.realpath(stub), version=(2, 1, 353))

    old = make_stub_claude("2.1.200 (Claude Code)")
    assert old == stub
    with pytest.raises(HarnessError):
        locate_claude(environ, workspace)
