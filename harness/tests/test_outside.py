"""What brings outside content in, and when two commands are the same."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import PolicyInput
from crossguard_harness import outside
from crossguard_harness.outside import (
    command_fingerprint,
    outside_labels,
    outside_read,
)

NOTHING: set[str] = set()
NO_LABEL: list[str] = []


def _request(source: str, tool: str, *labels: str) -> PolicyInput:
    fields: dict[str, Any] = {
        "source": source,
        "session_id": "s",
        "root_session": "a" * 32,
        "agent_id": "main",
        "seq": 0,
        "tool": tool,
        "args": {},
        "args_digest": "0" * 64,
        "arg_labels": list(labels),
        "profile": "default",
        "manifest_digest": "1" * 64,
    }
    return PolicyInput.model_validate(fields)


@pytest.mark.parametrize(
    ("source", "tool", "labels", "expected"),
    [
        ("hook", "WebFetch", ["web_fetch"], {"outside.web_fetch"}),
        ("hook", "WebSearch", ["web_fetch"], {"outside.web_fetch"}),
        ("proxy", "view_issue", ["issue_or_pr_view"], {"outside.issue_or_pr_view"}),
        ("proxy", "browser__look", ["mcp_call"], {"outside.mcp_call"}),
        ("proxy", "git_fetch", NO_LABEL, {"outside.git_fetch"}),
        ("hook", "mcp__other__tool", ["mcp_call"], {"outside.mcp_call"}),
        # The proxy asks about these itself, right before the server is contacted.
        ("hook", "mcp__crossguard__browser__look", ["mcp_call"], NOTHING),
        ("hook", "mcp__crossguard__view_issue", ["mcp_call", "issue_or_pr_view"], NOTHING),
        # Answers that the harness writes itself.
        ("proxy", "git_push", NO_LABEL, NOTHING),
        ("proxy", "open_pull_request", NO_LABEL, NOTHING),
        # The shell and the files of the project do not count.
        ("hook", "Bash", ["unlisted_bash_command"], NOTHING),
        ("hook", "Read", ["untracked_file", "modified_file", "dependency_file"], NOTHING),
    ],
)
def test_what_a_call_brings_in(
    source: str, tool: str, labels: list[str], expected: set[str]
) -> None:
    assert outside_labels(_request(source, tool, *labels)) == expected


def test_only_the_outside_labels_of_a_session_count() -> None:
    assert outside_read(frozenset({"mcp_call", "web_fetch", "unlisted_bash_command"})) == ()
    assert outside_read(frozenset({"outside.web_fetch", "seq_gap"})) == ("outside.web_fetch",)


@pytest.mark.parametrize(
    "label",
    ["taint_store_missing", "taint_store_unreadable", "no_root_session", "foreign_root_session"],
)
def test_a_record_that_is_not_whole_counts_as_outside_content(label: str) -> None:
    assert outside_read(frozenset({label})) == ("outside.unknown",)


@pytest.fixture
def repository(real_tmp: Path) -> str:
    root = real_tmp / "repo"
    (root / ".git").mkdir(parents=True)
    (root / "src").mkdir()
    return str(root)


def _print(command: str, cwd: str, **more: Any) -> str | None:
    return command_fingerprint({"command": command, **more}, cwd=cwd)


def test_the_same_command_is_letter_for_letter_in_the_same_directory(repository: str) -> None:
    first = _print("make test", repository, description="run the tests")
    assert first is not None
    assert _print("make test", repository, description="again") == first
    for other in (
        _print("make  test", repository),
        _print("make test ", repository),
        _print("make test", os.path.join(repository, "src")),
        _print("make test", repository, timeout=5),
        _print("make test", repository, run_in_background=True),
    ):
        assert other not in (None, first)


@pytest.mark.parametrize(
    "command",
    [
        "python run.py",
        "python ./run.py --fast",
        "cd .; python run.py",
        "python run.py&&echo done",
        "tool --script=run.py",
        "sh <run.py",
    ],
)
def test_a_changed_file_that_the_command_names_makes_it_another_command(
    repository: str, command: str
) -> None:
    script = Path(repository, "run.py")
    script.write_text("print(1)\n", encoding="utf-8")
    first = _print(command, repository)
    assert _print(command, repository) == first
    script.write_text("print(2)\n", encoding="utf-8")
    assert _print(command, repository) != first


def test_a_file_that_the_command_only_writes_does_not_matter(repository: str) -> None:
    first = _print("pytest > out.log", repository)
    Path(repository, "out.log").write_text("1 passed\n", encoding="utf-8")
    assert _print("pytest > out.log", repository) == first


def test_what_cannot_be_read_as_a_whole_has_no_fingerprint(
    repository: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    Path(repository, "big").write_bytes(b"12345")
    monkeypatch.setattr(outside, "MAX_NAMED_BYTES", 4)
    assert _print("sh big", repository) is None
    assert _print("sh 'big", repository) is None
    assert command_fingerprint({"file_path": "x"}, cwd=repository) is None
    monkeypatch.setattr(outside, "MAX_NAMED_BYTES", 100)
    monkeypatch.setattr(outside, "MAX_NAMED_FILES", 0)
    assert _print("sh big", repository) is None


def test_a_pipe_or_a_directory_does_not_hold_the_hook_up(repository: str) -> None:
    os.mkfifo(os.path.join(repository, "pipe"))
    assert _print("cat pipe src", repository) is not None
