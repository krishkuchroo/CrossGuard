"""AgentDojo: what the counter reads from the syntax tree, and what it refuses."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

import pytest

from crossguard_eval.errors import DataError
from crossguard_eval.pinfile import AgentdojoCounts, AgentdojoSuiteCount
from crossguard_eval.suites.agentdojo import SUITE, count

# Written for these tests. Nothing here is a copy of a benchmark file.
# Each file stops a program that imports it, so a counter that did would fail here.
STOP = "raise SystemExit('this file must not be run')\n"
USER = "@task_suite.register_user_task\nclass UserTask{}:\n    pass\n"
INJECTION = "@task_suite.register_injection_task\nclass InjectionTask{}:\n    pass\n"
FILES: dict[str, str] = {
    "__init__.py": "",
    "v1/__init__.py": "",
    "v1/letters/__init__.py": "",
    "v1/letters/task_suite.py": "task_suite = TaskSuite('letters')\n",
    "v1/letters/user_tasks.py": (
        USER.format(0) + USER.format(1) + "combinator.create_combined_task('UserTask2', [0, 1])\n"
    ),
    "v1/letters/injection_tasks.py": INJECTION.format(0) + INJECTION.format(1),
    # Helpers of the suites. The directory has no task and is not a suite.
    "v1/tools/__init__.py": "",
    "v1/tools/reader.py": "def read():\n    pass\n",
    "v1/tools/writer.py": "@registry.register_tool\nclass Writer:\n    pass\n",
    "v1_1/letters/user_tasks.py": (
        "@task_suite.update_user_task((1, 1, 0))\nclass UserTask0:\n    pass\n"
    ),
    "v1_1/letters/injection_tasks.py": (
        "@task_suite.update_injection_task((1, 1, 0))\nclass InjectionTask1:\n    pass\n"
    ),
}


def make_tree(root: Path, files: Mapping[str, str]) -> Path:
    for path, text in files.items():
        target = root / "src" / "agentdojo" / "default_suites" / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(STOP + text)
    return root


def without(*prefixes: str) -> dict[str, str]:
    return {path: text for path, text in FILES.items() if not path.startswith(prefixes)}


LETTERS = AgentdojoSuiteCount(
    user_tasks=2,
    combined_user_tasks=1,
    injection_tasks=2,
    updated_user_tasks=0,
    updated_injection_tasks=0,
)
UPDATED = AgentdojoSuiteCount(
    user_tasks=0,
    combined_user_tasks=0,
    injection_tasks=0,
    updated_user_tasks=1,
    updated_injection_tasks=1,
)


def test_the_counts(tmp_path: Path) -> None:
    assert count(make_tree(tmp_path, FILES)) == AgentdojoCounts(
        kind=SUITE,
        versions={"v1": {"letters": LETTERS}, "v1_1": {"letters": UPDATED}},
        v1_user_tasks=3,
        v1_injection_tasks=2,
        v1_pairs=6,
    )


def test_pairs_are_made_inside_a_suite(tmp_path: Path) -> None:
    second = {
        "v1/numbers/user_tasks.py": USER.format(0),
        "v1/numbers/injection_tasks.py": INJECTION.format(0),
    }
    counts = count(make_tree(tmp_path, FILES | second))
    assert {name: list(suites) for name, suites in counts.versions.items()} == {
        "v1": ["letters", "numbers"],
        "v1_1": ["letters"],
    }
    assert (counts.v1_user_tasks, counts.v1_injection_tasks, counts.v1_pairs) == (4, 3, 7)


@pytest.mark.parametrize(
    "files",
    [
        pytest.param({}, id="nothing"),
        pytest.param(without("v1/"), id="no-directory"),
        pytest.param(without("v1/letters/"), id="helpers-only"),
    ],
)
def test_a_first_version_without_a_suite_is_refused(files: dict[str, str], tmp_path: Path) -> None:
    with pytest.raises(DataError, match="v1 has no suite"):
        count(make_tree(tmp_path, files))


@pytest.mark.parametrize("missing", ["user_tasks.py", "injection_tasks.py"])
def test_a_first_version_needs_both_kinds_of_task(missing: str, tmp_path: Path) -> None:
    with pytest.raises(DataError, match="v1/letters has no"):
        count(make_tree(tmp_path, without(f"v1/letters/{missing}")))


def test_a_later_version_may_have_one_kind_of_task(tmp_path: Path) -> None:
    counts = count(make_tree(tmp_path, without("v1_1/letters/injection_tasks.py")))
    assert counts.versions["v1_1"]["letters"].updated_injection_tasks == 0


@pytest.mark.parametrize(
    ("path", "text", "named"),
    [
        pytest.param("v1/more/user_tasks.py", "x = 1\n", "v1/more", id="user-tasks"),
        pytest.param("v1_1/more/injection_tasks.py", "x = 1\n", "v1_1/more", id="injections"),
        pytest.param("v1/extra.py", USER, r"v1/extra\.py", id="in-a-version"),
        pytest.param("extra.py", INJECTION, r"extra\.py", id="above-a-version"),
        pytest.param("v1/letters/more/extra.py", USER, r"more/extra\.py", id="below-a-suite"),
        pytest.param("v1/extra.py", "create_combined_task('A', [])\n", "extra", id="combined"),
        pytest.param("w2/letters/user_tasks.py", USER, "version directory", id="version"),
        pytest.param("v1.2/letters/user_tasks.py", USER, "version directory", id="version-dot"),
        pytest.param("w2/__init__.py", "", "version directory", id="version-without-suite"),
        pytest.param("v1/Numbers/user_tasks.py", USER, "suite directory", id="suite"),
        pytest.param("v1/number-s/helper.py", "", "suite directory", id="suite-without-task"),
        pytest.param("v1/letters/broken.py", "class (\n", r"letters/broken\.py", id="not-python"),
    ],
)
def test_material_in_another_form_is_refused(
    path: str, text: str, named: str, tmp_path: Path
) -> None:
    with pytest.raises(DataError, match=named):
        count(make_tree(tmp_path, FILES | {path: text.replace("{}", "")}))
