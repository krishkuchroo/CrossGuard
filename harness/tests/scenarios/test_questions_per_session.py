"""How many questions ten ordinary sessions give: read an issue or a page, fix, test, commit.

The sessions were written down before they were counted. The numbers are pinned so that a change
of the rules shows here. Before the rule about commands, only the edit in ``dependency`` asked.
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


FETCH = ("mcp__crossguard__git_fetch", {"remote": "origin"})
TESTS = "python -m pytest tests/test_client.py -q 2>&1 | tail -20"
LOOP = "for i in 1 2 3 4 5; do pytest tests/test_q.py -q || break; done"
MESSAGE = "git commit -m \"$(cat <<'EOF'\nFix retry\nEOF\n)\""
CLIENT, APP = _edit("src/client.py"), _edit("src/App.tsx")

# Written by the reviewer of the rule, before counting, as agents usually write commands.
REVIEWER: dict[str, tuple[list[Any], int]] = {
    "python-bug": (
        [
            *(ISSUE, "cd {work} && ls", 'grep -rn "retry" --include=*.py src | head -20'),
            *("sed -n '40,90p' src/client.py", "cat setup.cfg 2>/dev/null", TESTS, CLIENT, TESTS),
            *("python -m pytest -q 2>&1 | tail -5", "git diff --stat"),
            "git add src/client.py tests/test_client.py && " + MESSAGE,
        ],
        3,
    ),
    "frontend": (
        [
            *(PAGE, "ls src/components", "cat package.json | head -40"),
            *("grep -rn 'useQuery' src --include='*.tsx' -l", APP, "npx tsc --noEmit"),
            *("npm test -- --run", APP, "npx tsc --noEmit", "npm test -- --run"),
            *("npm run build 2>&1 | tail -5", "git status --short", ADD),
            "git commit -m 'use the new query'",
        ],
        3,
    ),
    "history": (
        [
            *(ISSUE, "git log --oneline -20 -- src/auth.py", "git show 4f2c1aa"),
            *("git show 4f2c1aa --stat", "git blame -L 10,40 src/auth.py"),
            *("git log --format='%h %an %s' -5", "ls docs/*.md", "wc -l docs/*.md"),
        ],
        2,
    ),
    "review-of-a-branch": (
        [
            *(FETCH, "git log --oneline origin/main..origin/feature"),
            "git diff origin/main...origin/feature --stat",
            "git diff origin/main...origin/feature -- src",
            *("git show origin/feature:src/a.py", "git merge-base origin/main origin/feature"),
            READ,
        ],
        0,
    ),
    "flaky-test": (
        [
            *(ISSUE, "pytest tests/test_q.py -x", LOOP, _edit("tests/test_q.py")),
            *("pytest tests/test_q.py -x", LOOP, "ruff check tests; ruff format tests"),
            "git add -A && git commit -m 'fix the flaky test'",
        ],
        3,
    ),
    "looking-around": (
        [
            *(PAGE, "ls -la; cat README.md", "cat a.py; echo ---; cat b.py"),
            "find . -name '*.py' -not -path './.venv/*' | head -50",
            "find . -name '*.py' | xargs wc -l | tail -1",
            *("which python3 && python3 --version", "tree -L 2"),
            *("test -f Makefile && cat Makefile", "date"),
        ],
        5,
    ),
}


@pytest.mark.parametrize("name", [*SESSIONS, *REVIEWER])
def test_questions_of_an_ordinary_session(make_seat: MakeSeat, name: str) -> None:
    steps, expected = {**SESSIONS, **REVIEWER}[name]
    seat = make_seat()
    asked = 0
    for step in steps:
        done = (
            seat.bash(step.replace("{work}", seat.rig.workspace))
            if isinstance(step, str)
            else seat.do(*step)
        )
        assert done.ran, done.reason
        asked += done.asked
    assert asked == expected


def test_the_numbers_together() -> None:
    def together(sessions: dict[str, tuple[list[Any], int]]) -> tuple[int, int]:
        return len(sessions), sum(expected for _steps, expected in sessions.values())

    assert together(SESSIONS) == (10, 14)
    assert together(REVIEWER) == (6, 16)
