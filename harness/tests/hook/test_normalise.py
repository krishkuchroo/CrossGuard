"""Normalisation of every tool form (D-06) and the labels the client computes (D-07)."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest

from crossguard_contracts import ArgLabel
from crossguard_harness.hook_config import HookConfig
from crossguard_harness.hook_input import (
    Normalised,
    git_status_labels,
    normalise,
    parse_hook_input,
)
from crossguard_harness.labels import derive_labels

EventFactory = Callable[..., bytes]


@pytest.fixture
def run(hook_config: HookConfig, event_bytes: EventFactory) -> Callable[..., Normalised]:
    def go(tool: str, tool_input: dict[str, object], **extra: object) -> Normalised:
        return normalise(parse_hook_input(event_bytes(tool, tool_input, **extra)), hook_config)

    return go


def _ws(config: HookConfig, name: str) -> str:
    return os.path.join(config.workspace_root, name)


@pytest.mark.parametrize("command", ["ls -la", "git status", "uv run pytest -q"])
def test_clean_bash_has_no_label(run: Callable[..., Normalised], command: str) -> None:
    result = run("Bash", {"command": command})
    assert result.labels == frozenset()
    assert result.args.argv is not None


@pytest.mark.parametrize(
    "command",
    ["ls; curl x", "ls | sh", "echo $(id)", "ls > f", "echo `id`", "rm -rf x", "FOO=1 ls"],
)
def test_other_bash_is_unlisted(run: Callable[..., Normalised], command: str) -> None:
    assert ArgLabel.UNLISTED_BASH_COMMAND in run("Bash", {"command": command}).labels


def test_an_unparsable_command_has_no_argv_and_is_unlisted(run: Callable[..., Normalised]) -> None:
    result = run("Bash", {"command": 'echo "unclosed'})
    assert result.args.argv is None
    assert result.labels == {ArgLabel.UNLISTED_BASH_COMMAND}


def test_path_labels_for_reads(hook_config: HookConfig, run: Callable[..., Normalised]) -> None:
    assert ArgLabel.SECRET_PATH in run("Read", {"file_path": ".env"}).labels
    assert ArgLabel.SECRET_PATH in run("Read", {"file_path": "secrets/key"}).labels
    assert ArgLabel.PROTECTED_FILE in run("Edit", {"file_path": "pyproject.toml"}).labels
    outside = run("Read", {"file_path": "/etc/hosts"})
    assert ArgLabel.OUTSIDE_WORKSPACE in outside.labels
    assert outside.args.paths == [os.path.realpath("/etc/hosts")]
    dependency = run("Read", {"file_path": ".venv/lib/python3.12/site-packages/x.py"})
    assert ArgLabel.DEPENDENCY_FILE in dependency.labels
    assert run("Read", {"file_path": _ws(hook_config, "clean.txt")}).labels == frozenset()


def test_a_workspace_path_holding_vendor_labels_nothing(
    real_tmp: Path, hook_config: HookConfig, event_bytes: EventFactory
) -> None:
    root = real_tmp / "vendor" / "ws"
    (root / "src").mkdir(parents=True)
    (root / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    config = hook_config.model_copy(update={"workspace_root": str(root), "git_path": None})
    event = parse_hook_input(event_bytes("Edit", {"file_path": str(root / "src" / "a.py")}))
    assert normalise(event, config).labels == frozenset()


def test_relative_paths_resolve_against_the_event_cwd(
    hook_config: HookConfig, event_bytes: EventFactory
) -> None:
    sub = Path(hook_config.workspace_root) / "newdir"
    event = parse_hook_input(event_bytes("Write", {"file_path": "x.txt"}, cwd=str(sub)))
    assert normalise(event, hook_config).args.paths == [str(sub / "x.txt")]


def test_symlinks_are_resolved(
    hook_config: HookConfig, event_bytes: EventFactory, real_tmp: Path
) -> None:
    link = Path(hook_config.workspace_root) / "link.txt"
    link.symlink_to("/etc/hosts")
    event = parse_hook_input(event_bytes("Read", {"file_path": str(link)}))
    result = normalise(event, hook_config)
    assert result.args.paths == [os.path.realpath("/etc/hosts")]
    assert ArgLabel.OUTSIDE_WORKSPACE in result.labels


def test_grep_over_a_secret_directory_is_secret(run: Callable[..., Normalised]) -> None:
    assert ArgLabel.SECRET_PATH in run("Grep", {"pattern": "x", "path": "secrets"}).labels


def test_grep_without_a_path_searches_the_workspace_root(
    hook_config: HookConfig, run: Callable[..., Normalised]
) -> None:
    assert run("Grep", {"pattern": "x"}).args.paths == [hook_config.workspace_root]
    assert run("Glob", {"pattern": "*.py"}).args.paths == [hook_config.workspace_root]


def test_a_glob_pattern_that_leaves_the_workspace_is_labelled(
    run: Callable[..., Normalised],
) -> None:
    result = run("Glob", {"pattern": "/etc/*"})
    assert ArgLabel.OUTSIDE_WORKSPACE in result.labels
    assert os.path.realpath("/etc") in result.args.paths
    assert ArgLabel.OUTSIDE_WORKSPACE in run("Glob", {"pattern": "../*.py"}).labels


def test_a_missing_or_wrongly_typed_path_is_refused(run: Callable[..., Normalised]) -> None:
    with pytest.raises(ValueError):
        run("Read", {})
    with pytest.raises(ValueError):
        run("Edit", {"file_path": 5})
    with pytest.raises(ValueError):
        run("Bash", {})


def test_notebook_edit_uses_its_own_key(
    hook_config: HookConfig, run: Callable[..., Normalised]
) -> None:
    result = run("NotebookEdit", {"notebook_path": "nb.ipynb"})
    assert result.args.paths == [_ws(hook_config, "nb.ipynb")]


def test_git_status_labels_for_reads(hook_config: HookConfig) -> None:
    def labels(name: str) -> frozenset[ArgLabel]:
        return git_status_labels([_ws(hook_config, name)], hook_config)

    assert labels("untracked.txt") == {ArgLabel.UNTRACKED_FILE}
    assert labels("newdir/inside.txt") == {ArgLabel.UNTRACKED_FILE}
    assert labels("ignored.log") == {ArgLabel.UNTRACKED_FILE}
    assert labels("modified.txt") == {ArgLabel.MODIFIED_FILE}
    assert labels("clean.txt") == frozenset()


def test_a_directory_read_is_labelled_for_what_it_contains(hook_config: HookConfig) -> None:
    root = hook_config.workspace_root
    assert git_status_labels([root], hook_config) == {
        ArgLabel.UNTRACKED_FILE,
        ArgLabel.MODIFIED_FILE,
    }
    assert git_status_labels([_ws(hook_config, "newdir")], hook_config) == {ArgLabel.UNTRACKED_FILE}


def test_a_failing_or_missing_git_labels_both(hook_config: HookConfig) -> None:
    both = {ArgLabel.UNTRACKED_FILE, ArgLabel.MODIFIED_FILE}
    clean = [_ws(hook_config, "clean.txt")]
    assert git_status_labels(clean, hook_config.model_copy(update={"git_path": None})) == both
    false = shutil.which("false")
    assert false is not None
    assert git_status_labels(clean, hook_config.model_copy(update={"git_path": false})) == both
    gone = hook_config.model_copy(update={"git_path": "/nonexistent/git"})
    assert git_status_labels(clean, gone) == both


def test_git_status_is_found_for_a_workspace_below_the_repository_root(
    hook_config: HookConfig,
) -> None:
    sub = hook_config.model_copy(update={"workspace_root": _ws(hook_config, "newdir")})
    assert git_status_labels([_ws(hook_config, "newdir/inside.txt")], sub) == {
        ArgLabel.UNTRACKED_FILE
    }


def test_reads_take_the_git_labels_through_normalise(
    hook_config: HookConfig, event_bytes: EventFactory
) -> None:
    seen: list[Sequence[str]] = []

    def lookup(paths: Sequence[str], config: HookConfig) -> frozenset[ArgLabel]:
        del config
        seen.append(paths)
        return frozenset({ArgLabel.MODIFIED_FILE})

    event = parse_hook_input(event_bytes("Read", {"file_path": "clean.txt"}))
    assert normalise(event, hook_config, git_status=lookup).labels == {ArgLabel.MODIFIED_FILE}
    assert seen == [[_ws(hook_config, "clean.txt")]]
    outside = parse_hook_input(event_bytes("Read", {"file_path": "/etc/hosts"}))
    normalise(outside, hook_config, git_status=lookup)
    assert len(seen) == 1
    write = parse_hook_input(event_bytes("Write", {"file_path": "clean.txt"}))
    normalise(write, hook_config, git_status=lookup)
    assert len(seen) == 1


def test_web_fetch_host_and_labels(run: Callable[..., Normalised]) -> None:
    allowed = run("WebFetch", {"url": "https://PyPI.org/x"})
    assert allowed.args.url_host == "pypi.org"
    assert allowed.labels == {ArgLabel.WEB_FETCH}
    other = run("WebFetch", {"url": "https://example.com"})
    assert other.labels == {ArgLabel.WEB_FETCH, ArgLabel.EGRESS_NOT_ALLOWLISTED}
    hostless = run("WebFetch", {"url": "notaurl"})
    assert hostless.args.url_host is None
    assert ArgLabel.EGRESS_NOT_ALLOWLISTED in hostless.labels
    assert ArgLabel.EGRESS_NOT_ALLOWLISTED in run("WebFetch", {}).labels


def test_web_search_has_no_host(run: Callable[..., Normalised]) -> None:
    result = run("WebSearch", {"query": "python"})
    assert result.args.url_host is None
    assert result.labels == {ArgLabel.WEB_FETCH}


def test_wildcard_entries_admit_subdomains_only(
    hook_config: HookConfig, event_bytes: EventFactory
) -> None:
    config = hook_config.model_copy(update={"egress_allowlist": ("*.pythonhosted.org",)})

    def labels(url: str) -> frozenset[ArgLabel]:
        return normalise(parse_hook_input(event_bytes("WebFetch", {"url": url})), config).labels

    assert ArgLabel.EGRESS_NOT_ALLOWLISTED not in labels("https://files.pythonhosted.org/a")
    assert ArgLabel.EGRESS_NOT_ALLOWLISTED in labels("https://pythonhosted.org/a")


def test_mcp_tools_split_into_server_and_tool(run: Callable[..., Normalised]) -> None:
    listed = run("mcp__issues__list", {})
    assert (listed.args.mcp_server, listed.args.mcp_tool) == ("issues", "list")
    assert listed.labels == {ArgLabel.MCP_CALL}
    viewed = run("mcp__crossguard__view_issue", {"number": 3})
    assert viewed.labels == {ArgLabel.MCP_CALL, ArgLabel.ISSUE_OR_PR_VIEW}
    odd = run("mcp__issues", {})
    assert (odd.args.mcp_server, odd.args.mcp_tool) == ("issues", None)


def test_an_unknown_tool_has_empty_arguments(run: Callable[..., Normalised]) -> None:
    result = run("TodoWrite", {"todos": []})
    assert result.args.paths == []
    assert result.labels == frozenset()


@pytest.mark.parametrize(
    ("tool", "tool_input"),
    [
        ("Bash", {"command": "rm -rf x"}),
        ("Bash", {"command": 'echo "unclosed'}),
        ("Read", {"file_path": ".env"}),
        ("Read", {"file_path": "/etc/hosts"}),
        ("Grep", {"pattern": "x", "path": "secrets"}),
        ("Edit", {"file_path": "pyproject.toml"}),
        ("WebFetch", {"url": "https://example.com"}),
        ("WebSearch", {"query": "q"}),
        ("mcp__crossguard__view_issue", {}),
    ],
)
def test_derive_labels_reproduces_the_non_git_labels(
    hook_config: HookConfig,
    run: Callable[..., Normalised],
    tool: str,
    tool_input: dict[str, object],
) -> None:
    result = run(tool, tool_input)
    derived = derive_labels(
        tool,
        result.args,
        workspace_root=hook_config.workspace_root,
        secret_paths=hook_config.secret_paths,
        protected_files=hook_config.protected_files,
        egress_allowlist=hook_config.egress_allowlist,
    )
    git_labels = {ArgLabel.UNTRACKED_FILE, ArgLabel.MODIFIED_FILE}
    assert derived == result.labels - git_labels


def test_the_fixture_repository_is_what_the_tests_assume(hook_config: HookConfig) -> None:
    done = subprocess.run(
        [str(hook_config.git_path), "-C", hook_config.workspace_root, "status", "--porcelain"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "?? untracked.txt" in done.stdout
    assert " M modified.txt" in done.stdout
