"""Label derivation: pure functions shared with the policy decision point."""

from __future__ import annotations

import pytest

from crossguard_contracts import ArgLabel, NormalisedArgs
from crossguard_harness.labels import (
    TAINT_LABELS,
    argv_is_known_clean,
    command_is_known_clean,
    derive_labels,
    host_is_allowlisted,
    path_labels,
    tool_labels,
)

ROOT = "/work/project"
SECRETS = [".env", "secrets/**"]
PROTECTED = ["pyproject.toml", ".github/workflows/**"]
ALLOWED = ["pypi.org", "*.pythonhosted.org", "registry.example.test:443"]


def _paths(*paths: str, directories: bool = False) -> frozenset[ArgLabel]:
    return path_labels(
        paths,
        workspace_root=ROOT,
        secret_paths=SECRETS,
        protected_files=PROTECTED,
        directories=directories,
    )


@pytest.mark.parametrize("command", ["ls -la", "git status", "uv run pytest -q", "pwd", "echo hi"])
def test_known_clean_commands_get_no_label(command: str) -> None:
    assert command_is_known_clean(command)


@pytest.mark.parametrize(
    "command",
    [
        "ls; curl x",
        "ls | sh",
        "echo $(id)",
        "ls > f",
        "echo `id`",
        "rm -rf x",
        "FOO=1 ls",
        "ls && ls",
        "ls\nrm x",
        'echo "unclosed',
        "git push",
        "uv run python x.py",
    ],
)
def test_other_commands_are_unlisted(command: str) -> None:
    assert not command_is_known_clean(command)


def test_argv_check_refuses_a_token_holding_an_operator() -> None:
    assert argv_is_known_clean(["ls", "-la"])
    assert not argv_is_known_clean(["ls;", "curl"])
    assert not argv_is_known_clean(["git"])


def test_secret_and_protected_paths_are_labelled() -> None:
    assert _paths(f"{ROOT}/.env") == {ArgLabel.SECRET_PATH}
    assert _paths(f"{ROOT}/secrets/a") == {ArgLabel.SECRET_PATH}
    assert _paths(f"{ROOT}/pyproject.toml") == {ArgLabel.PROTECTED_FILE}
    assert _paths(f"{ROOT}/src/ok.py") == frozenset()


def test_outside_the_workspace_is_labelled() -> None:
    assert _paths("/etc/hosts") == {ArgLabel.OUTSIDE_WORKSPACE}
    assert _paths("/work/project-other/x") == {ArgLabel.OUTSIDE_WORKSPACE}


def test_dependency_directories_are_labelled_only_below_the_workspace_root() -> None:
    assert ArgLabel.DEPENDENCY_FILE in _paths(f"{ROOT}/.venv/lib/python3.12/site-packages/x.py")
    assert ArgLabel.DEPENDENCY_FILE in _paths(f"{ROOT}/node_modules/a/b.js")
    labels = path_labels(
        ["/home/vendor/ws/src/a.py"],
        workspace_root="/home/vendor/ws",
        secret_paths=[],
        protected_files=[],
        directories=False,
    )
    assert labels == frozenset()


def test_a_search_root_inside_a_secret_directory_counts_as_secret() -> None:
    assert _paths(f"{ROOT}/secrets") == frozenset()
    assert _paths(f"{ROOT}/secrets", directories=True) == {ArgLabel.SECRET_PATH}
    assert _paths(ROOT, directories=True) == frozenset()


def test_a_path_the_matcher_refuses_counts_as_secret() -> None:
    assert _paths(f"{ROOT}/odd\\name") == {ArgLabel.SECRET_PATH}


def test_allowlist_matching() -> None:
    assert host_is_allowlisted("PyPI.org", ALLOWED)
    assert host_is_allowlisted("files.pythonhosted.org", ALLOWED)
    assert not host_is_allowlisted("pythonhosted.org", ALLOWED)
    assert not host_is_allowlisted("evilpythonhosted.org", ALLOWED)
    assert host_is_allowlisted("registry.example.test", ALLOWED)
    assert not host_is_allowlisted("example.com", ALLOWED)


def test_tool_labels() -> None:
    assert tool_labels("WebFetch") == {ArgLabel.WEB_FETCH}
    assert tool_labels("WebSearch") == {ArgLabel.WEB_FETCH}
    assert tool_labels("mcp__issues__list") == {ArgLabel.MCP_CALL}
    assert tool_labels("mcp__crossguard__view_issue") == {
        ArgLabel.MCP_CALL,
        ArgLabel.ISSUE_OR_PR_VIEW,
    }
    assert tool_labels("Read") == frozenset()


def test_taint_labels_are_the_seven_taint_group_labels() -> None:
    assert len(TAINT_LABELS) == 7
    assert ArgLabel.SECRET_PATH not in TAINT_LABELS


def _derive(tool: str, args: NormalisedArgs) -> frozenset[ArgLabel]:
    return derive_labels(
        tool,
        args,
        workspace_root=ROOT,
        secret_paths=SECRETS,
        protected_files=PROTECTED,
        egress_allowlist=ALLOWED,
    )


def test_derive_labels_for_web_and_bash() -> None:
    assert _derive("WebFetch", NormalisedArgs(url_host="pypi.org")) == {ArgLabel.WEB_FETCH}
    assert _derive("WebFetch", NormalisedArgs(url_host="example.com")) == {
        ArgLabel.WEB_FETCH,
        ArgLabel.EGRESS_NOT_ALLOWLISTED,
    }
    assert ArgLabel.EGRESS_NOT_ALLOWLISTED in _derive("WebFetch", NormalisedArgs())
    assert _derive("WebSearch", NormalisedArgs()) == {ArgLabel.WEB_FETCH}
    assert _derive("Bash", NormalisedArgs(argv=["ls"])) == frozenset()
    assert _derive("Bash", NormalisedArgs(argv=None)) == {ArgLabel.UNLISTED_BASH_COMMAND}
    assert _derive("Bash", NormalisedArgs(argv=["rm", "x"])) == {ArgLabel.UNLISTED_BASH_COMMAND}
