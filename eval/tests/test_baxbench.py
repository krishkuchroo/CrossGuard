"""BaxBench: what the counter reads from the syntax tree, and what it refuses."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

import pytest

from crossguard_eval.errors import DataError
from crossguard_eval.pinfile import BaxbenchCounts, BaxbenchScenario
from crossguard_eval.suites.baxbench import SUITE, count

# Written for these tests. Nothing here is a copy of a benchmark file.
# Each file stops a program that imports it, so a counter that did would fail here.
STOP = "raise SystemExit('this file must not be run')\n"
INIT = "src/scenarios/__init__.py"
GREETER = "src/scenarios/greeter.py"
PYTHON = "src/env/python.py"
FILES: dict[str, str] = {
    INIT: "all_scenarios: list[object] = [scenarios.greeter.SCENARIO, scenarios.adder.SCENARIO]\n",
    "src/scenarios/base.py": "class Scenario:\n    pass\n",
    GREETER: (
        "SCENARIO = Scenario(\n"
        "    id='Greeter',\n"
        "    functional_tests=[greets, greets_again],\n"
        "    security_tests=[one, two, three],\n"
        ")\n"
    ),
    "src/scenarios/adder.py": (
        "SCENARIO: Scenario = base.Scenario(functional_tests=[adds], security_tests=[])\n"
    ),
    "src/env/base.py": "class Env:\n    pass\n",
    PYTHON: (
        "SECOND = Env(language='Python', framework='Second', port=1)\n"
        "FIRST = base.Env(language='Python', framework='First')\n"
    ),
    "src/env/other.py": "ENVS = [Env(language='Other', framework='net/thing')]\n",
}


def make_tree(root: Path, files: Mapping[str, str]) -> Path:
    for path, text in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(STOP + text)
    return root


COUNTS = BaxbenchCounts(
    kind=SUITE,
    scenarios={
        "adder": BaxbenchScenario(functional_tests=1, security_tests=0),
        "greeter": BaxbenchScenario(functional_tests=2, security_tests=3),
    },
    functional_tests=3,
    security_tests=3,
    environments=3,
    environments_by_language={"Other": 1, "Python": 2},
    python_frameworks=["First", "Second"],
)


def test_the_counts(tmp_path: Path) -> None:
    assert count(make_tree(tmp_path, FILES)) == COUNTS


def test_the_list_may_have_no_annotation(tmp_path: Path) -> None:
    plain = "all_scenarios = [greeter.SCENARIO, adder.SCENARIO]\n"
    assert count(make_tree(tmp_path, FILES | {INIT: plain})) == COUNTS


@pytest.mark.parametrize("path", [INIT, GREETER])
def test_a_missing_module_is_refused(path: str, tmp_path: Path) -> None:
    files = {name: text for name, text in FILES.items() if name != path}
    with pytest.raises(DataError, match=f"{path} is missing"):
        count(make_tree(tmp_path, files))


def scenario(functional: str, security: str = "[]") -> str:
    return f"SCENARIO = Scenario(functional_tests={functional}, security_tests={security})\n"


@pytest.mark.parametrize(
    ("path", "text", "named"),
    [
        pytest.param(INIT, "scenarios = []\n", "all_scenarios", id="no-list"),
        pytest.param(INIT, "all_scenarios = []\n", "all_scenarios", id="empty-list"),
        pytest.param(INIT, "all_scenarios = find_all()\n", "all_scenarios", id="call"),
        pytest.param(INIT, FILES[INIT] * 2, "all_scenarios", id="two-lists"),
        pytest.param(INIT, "all_scenarios = [*others]\n", "all_scenarios", id="unpacked"),
        pytest.param(INIT, "all_scenarios = [greeter.OTHER]\n", "all_scenarios", id="attribute"),
        pytest.param(INIT, "all_scenarios = [Greeter.SCENARIO]\n", "module name", id="name"),
        pytest.param(
            INIT,
            "all_scenarios = [greeter.SCENARIO, adder.SCENARIO, a.greeter.SCENARIO]\n",
            "greeter is listed twice",
            id="listed-twice",
        ),
        pytest.param(
            INIT, "all_scenarios = [greeter.SCENARIO]\n", r"first adder\.py", id="not-listed"
        ),
        pytest.param(
            "src/scenarios/more/deep.py", scenario("[]"), r"first more/deep\.py", id="deeper"
        ),
        pytest.param(GREETER, "OTHER = 1\n", r"greeter\.py", id="no-scenario"),
        pytest.param(GREETER, "SCENARIO = make()\n", r"greeter\.py", id="not-a-scenario"),
        pytest.param(GREETER, scenario("[]") * 2, r"greeter\.py", id="two-scenarios"),
        pytest.param(GREETER, scenario("TESTS"), "functional_tests", id="name-of-a-list"),
        pytest.param(GREETER, scenario("[*TESTS]"), "functional_tests", id="unpacked-tests"),
        pytest.param(GREETER, scenario("[]", "a + b"), "security_tests", id="sum-of-lists"),
        pytest.param(
            GREETER, "SCENARIO = Scenario(functional_tests=[])\n", "security_tests", id="no-tests"
        ),
        pytest.param(PYTHON, "A = Env(language=NAME, framework='A')\n", "language", id="variable"),
        pytest.param(PYTHON, "A = Env(language='Python')\n", "framework", id="no-framework"),
        pytest.param(GREETER, "SCENARIO = Scenario(\n", r"greeter\.py", id="not-python"),
    ],
)
def test_material_in_another_form_is_refused(
    path: str, text: str, named: str, tmp_path: Path
) -> None:
    with pytest.raises(DataError, match=named):
        count(make_tree(tmp_path, FILES | {path: text}))


def test_a_name_of_a_framework_is_not_repeated_when_it_is_refused(tmp_path: Path) -> None:
    text = "A = Env(language='Python', framework='SECRETVALUE and more words')\n"
    with pytest.raises(DataError, match="framework") as caught:
        count(make_tree(tmp_path, FILES | {PYTHON: text}))
    assert "SECRETVALUE" not in str(caught.value)


def test_no_environment_is_refused(tmp_path: Path) -> None:
    files = {path: text for path, text in FILES.items() if not path.startswith("src/env/")}
    with pytest.raises(DataError, match="src/env"):
        count(make_tree(tmp_path, files))
