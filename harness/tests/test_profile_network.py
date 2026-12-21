"""Network and tool rules of the sandbox profile."""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import Manifest
from crossguard_harness.base import HarnessError
from crossguard_harness.gitsource import resolve_git_dirs
from crossguard_harness.profile import (
    GITHUB_DENIED_DOMAINS,
    GITHUB_ROOTS,
    ProfileInputs,
    SandboxProfile,
    build_profile,
    check_allowed_tools,
    check_egress_entry,
    covers_github,
    select_profile,
)
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST


def _manifest(**profile_updates: list[str]) -> Manifest:
    data = Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8")).model_dump(mode="json")
    data["agent"]["profiles"]["default"].update(profile_updates)
    return Manifest.model_validate(data)


def _build(
    manifest: Manifest,
    workspace: str,
    harness_home: str,
    home: Path,
    environ: dict[str, str],
) -> SandboxProfile:
    dirs = resolve_git_dirs(workspace, environ=environ)
    return build_profile(
        ProfileInputs(
            manifest=manifest,
            manifest_digest="0" * 64,
            profile_name="default",
            platform="darwin",
            workspace_root=workspace,
            harness_home=harness_home,
            user_home=str(home),
            toolchain_dirs=(),
            git_dir=dirs.git_dir,
            git_common_dir=dirs.common_dir,
        )
    )


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ("github.com", True),
        ("api.github.com", True),
        ("*.github.com", True),
        ("*.api.github.com", True),
        ("*.com", True),
        ("*", True),
        ("raw.githubusercontent.com", True),
        ("githubusercontent.com", True),
        ("*.githubusercontent.com", True),
        ("GitHub.com.", True),
        ("github.com:443", True),
        ("  github.com ", True),
        ("pypi.org", False),
        ("files.pythonhosted.org", False),
        ("*.pythonhosted.org", False),
        ("pypi.org:443", False),
        ("notgithub.com", False),
        ("*.notgithub.com", False),
        ("github.com.evil.example", False),
        ("*.org", False),
    ],
)
def test_covers_github(entry: str, expected: bool) -> None:
    assert covers_github(entry) is expected


def test_github_constants() -> None:
    assert GITHUB_ROOTS == ("github.com", "githubusercontent.com")
    assert set(GITHUB_DENIED_DOMAINS) == {
        "github.com",
        "*.github.com",
        "githubusercontent.com",
        "*.githubusercontent.com",
    }


def test_build_refuses_a_github_entry_by_name(
    git_workspace: str,
    harness_home: str,
    isolated_home: Path,
    base_environ: dict[str, str],
) -> None:
    manifest = _manifest(egress_allowlist=["pypi.org", "api.github.com"])
    with pytest.raises(HarnessError) as caught:
        _build(manifest, git_workspace, harness_home, isolated_home, base_environ)
    assert "api.github.com" in caught.value.message
    assert caught.value.remedy is not None
    assert "harness's own tools" in caught.value.remedy


@pytest.mark.parametrize("entry", ["*", "*.com", "*.github.com", "raw.githubusercontent.com"])
def test_check_egress_entry_gives_the_github_message_for_covering_entries(entry: str) -> None:
    with pytest.raises(HarnessError) as caught:
        check_egress_entry(entry)
    assert entry in caught.value.message
    assert "GitHub" in caught.value.message


@pytest.mark.parametrize(
    "entry", ["https://pypi.org", "pypi.org/simple", "", " ", "example.*", "pypi .org", "pypi"]
)
def test_check_egress_entry_refuses_bad_syntax(entry: str) -> None:
    with pytest.raises(HarnessError) as caught:
        check_egress_entry(entry)
    assert repr(entry) in caught.value.message or entry in caught.value.message


@pytest.mark.parametrize("entry", ["pypi.org", "*.pythonhosted.org", "pypi.org:443", "PyPI.org"])
def test_check_egress_entry_accepts_hosts(entry: str) -> None:
    assert check_egress_entry(entry) == entry.lower()


def test_denied_domains_are_always_the_four_github_entries(
    git_workspace: str,
    harness_home: str,
    isolated_home: Path,
    base_environ: dict[str, str],
) -> None:
    for allowed in (["pypi.org"], []):
        manifest = _manifest(egress_allowlist=allowed)
        profile = _build(manifest, git_workspace, harness_home, isolated_home, base_environ)
        assert profile.intent.denied_domains == (
            "*.github.com",
            "*.githubusercontent.com",
            "github.com",
            "githubusercontent.com",
        )
        assert profile.intent.allowed_domains == tuple(sorted(allowed))


def test_allowed_tools_accept_bare_names() -> None:
    names = ["Read", "Edit", "Write", "Bash", "NotebookEdit", "Read"]
    assert check_allowed_tools(names) == ("Bash", "Edit", "NotebookEdit", "Read", "Write")


@pytest.mark.parametrize(
    "tool", ["Bash(git *)", "mcp__issues__view_issue", "mcp__", "", "1Read", "Read Edit"]
)
def test_allowed_tools_refuse_everything_else(tool: str) -> None:
    with pytest.raises(HarnessError) as caught:
        check_allowed_tools(["Read", tool])
    assert repr(tool) in caught.value.message


def test_build_refuses_a_bad_tool_name(
    git_workspace: str,
    harness_home: str,
    isolated_home: Path,
    base_environ: dict[str, str],
) -> None:
    manifest = _manifest(allowed_tools=["Read", "Bash(git *)"])
    with pytest.raises(HarnessError):
        _build(manifest, git_workspace, harness_home, isolated_home, base_environ)


def test_select_profile_lists_available_names() -> None:
    manifest = Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8"))
    with pytest.raises(HarnessError) as caught:
        select_profile(manifest, "nope")
    assert "'nope'" in caught.value.message
    assert "default" in caught.value.message
    assert select_profile(manifest, "default") is manifest.agent.profiles["default"]
