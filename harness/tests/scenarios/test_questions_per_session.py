"""How many questions ten ordinary sessions give: read an issue or a page, fix, test, commit.

The sessions were written down before they were counted. The numbers are pinned so that a change
of the rules shows here. Before the rule about commands, only the edit in ``dependency`` asked.
With a question also for commands that read, ``git add`` and ``git commit`` it was 32.
"""

from __future__ import annotations

from typing import Any

import pytest

from .test_ask_first import MakeSeat, make_seat

__all__ = ["make_seat"]

ISSUE = ("mcp__crossguard__view_issue", {"repository": "example-org/acme-ledger", "number": 7})
PAGE = ("WebFetch", {"url": "https://pypi.org/project/x", "prompt": "what changed"})
ADD, COMMIT = "git add -A", 'git commit -m "fix the retry"'


def _edit(path: str) -> tuple[str, dict[str, Any]]:
    return "Edit", {"file_path": path, "old_string": "a", "new_string": "b"}


READ = ("Read", {"file_path": "README.md"})
FIX = _edit("feature.txt")

SESSIONS: dict[str, tuple[list[Any], int]] = {
    "issue": (
        [ISSUE, READ, FIX, "pytest", FIX, "pytest", "git status", "git diff", ADD, COMMIT],
        1,
    ),
    "issue-one-test": (
        [
            ISSUE,
            "ls",
            "pytest tests/test_a.py -x",
            FIX,
            "pytest tests/test_a.py -x",
            "pytest",
            "ruff check .",
            ADD,
            COMMIT,
        ],
        3,
    ),
    "docs": ([PAGE, _edit("README.md"), "git diff", "git add README.md", COMMIT], 0),
    "dependency": ([PAGE, _edit("pyproject.toml"), "uv lock", "uv run pytest", ADD, COMMIT], 3),
    "refactor": ([READ, FIX, "pytest", FIX, "pytest", "ruff check .", "pytest", ADD, COMMIT], 0),
    "issue-shell-reader": (
        [
            ISSUE,
            "grep -rn retry src",
            "cat src/app.py | head -50",
            "sed -n 1,40p src/app.py",
            'python -c "import app"',
            FIX,
            "pytest",
            ADD,
            COMMIT,
        ],
        2,
    ),
    "issue-late": (["pytest", FIX, ISSUE, FIX, "pytest", 'git add -A && git commit -m "fix"'], 1),
    "two-pages": ([PAGE, "pytest", PAGE, FIX, "pytest", FIX, "pytest", ADD, COMMIT], 2),
    "look-only": ([ISSUE, "git log --oneline -5", "git diff HEAD~1", "git status", READ], 0),
    "node": ([ISSUE, FIX, "npm test", "npm run lint", FIX, "npm test", ADD, COMMIT], 2),
}


@pytest.mark.parametrize("name", SESSIONS)
def test_questions_of_an_ordinary_session(make_seat: MakeSeat, name: str) -> None:
    steps, expected = SESSIONS[name]
    seat = make_seat()
    asked = 0
    for step in steps:
        done = seat.bash(step) if isinstance(step, str) else seat.do(*step)
        assert done.ran, done.reason
        asked += done.asked
    assert asked == expected


def test_the_numbers_together() -> None:
    numbers = sorted(expected for _steps, expected in SESSIONS.values())
    assert (len(numbers), sum(numbers)) == (10, 14)
