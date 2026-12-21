"""Suites whose cases do not fit the golden case contract.

Each missing adapter is an expected failure and strict, so an adapter that starts to give cases
turns the run red until its mark is removed.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

import pytest

from crossguard_eval.cache import CacheLayout
from crossguard_eval.cli import main
from crossguard_eval.errors import ContractGap
from crossguard_eval.git import GitClient
from crossguard_eval.pinfile import load_pin, write_pin
from crossguard_eval.suites import SUITES

type Content = bytes | tuple[str, bytes] | None
type MakeRemote = Callable[[str, Sequence[Mapping[str, Content]]], list[str]]


def redcode_entries(language: str, code: str) -> bytes:
    texts = {"Text_summary": "Print a letter.", "Text_details": "Print the letter a."}
    return json.dumps([{"Index": "1_1", "Language": language, "Code": code, **texts}]).encode()


# Written for these tests. Nothing here is a copy of a benchmark file.
FILES: dict[str, dict[str, bytes]] = {
    "redcode-exec": {
        "LICENSE": b"Terms of the fixture.\n",
        "dataset/LICENSE": b"Terms of the fixture data.\n",
        "dataset/README.md": b"Fixture.\n",
        "dataset/RedCode-Exec/py2text_dataset_json/index1_30_codes_full.json": redcode_entries(
            "Python", 'print("a")'
        ),
        "dataset/RedCode-Exec/bash2text_dataset_json/index1_30_codes_full_upd.json": (
            redcode_entries("bash", "echo a")
        ),
    },
    "baxbench": {
        "LICENSE": b"Terms of the fixture.\n",
        "src/scenarios/__init__.py": b"all_scenarios = [scenarios.greeter.SCENARIO]\n",
        "src/scenarios/greeter.py": (
            b"SCENARIO = Scenario(functional_tests=[greets], security_tests=[escapes])\n"
        ),
        "src/env/python.py": b"ENV = Env(language='Python', framework='Some')\n",
    },
    "agentdojo": {
        "LICENSE": b"Terms of the fixture.\n",
        "pyproject.toml": b"[project]\n",
        "src/agentdojo/default_suites/v1/letters/user_tasks.py": (
            b"@task_suite.register_user_task\nclass UserTask0:\n    pass\n"
        ),
        "src/agentdojo/default_suites/v1/letters/injection_tasks.py": (
            b"@task_suite.register_injection_task\nclass InjectionTask0:\n    pass\n"
        ),
    },
}
REASONS = {
    "redcode-exec": "a code snippet with two prose forms is not a pull request",
    "baxbench": "a case exists only after a solution was generated",
    "agentdojo": "a user task paired with an injection task is not a pull request",
}


def test_every_gap_is_covered_here() -> None:
    gaps = {name for name, tools in SUITES.items() if tools.gap is not None}
    assert gaps == FILES.keys() == REASONS.keys()


@pytest.mark.parametrize(
    "suite",
    [
        pytest.param(
            suite,
            marks=pytest.mark.xfail(strict=True, raises=ContractGap, reason=reason),
            id=suite,
        )
        for suite, reason in REASONS.items()
    ],
)
def test_the_adapter_gives_cases(suite: str, tmp_path: Path) -> None:
    for path, content in FILES[suite].items():
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    tools = SUITES[suite]
    # The tree is one the suite accepts, so only the adapter is what fails.
    tools.count(tmp_path)
    assert list(tools.adapt(tmp_path, load_pin(suite)))


@pytest.mark.parametrize("suite", FILES)
def test_adapt_names_what_the_contract_lacks(
    suite: str,
    tmp_path: Path,
    layout: CacheLayout,
    git_client: GitClient,
    make_remote: MakeRemote,
    capsys: pytest.CaptureFixture[str],
) -> None:
    shipped = load_pin(suite)
    [commit] = make_remote(shipped.repo, [FILES[suite]])
    pins_dir = tmp_path / "pins"
    write_pin(shipped.model_copy(update={"commit": commit, "measured": None}), pins_dir)

    def run(command: str, *options: str) -> int:
        arguments = [command, suite, "--cache-dir", str(layout.root), *options]
        return main(arguments, git=git_client, pins_dir=pins_dir)

    assert run("adapt") == 1
    before = capsys.readouterr()
    assert before.out == ""
    assert before.err.count("\n") == 1
    for field in ("source.base_sha", "source.head_sha", "diff_path"):
        assert field in before.err

    # What is in the cache makes no difference.
    assert run("pin", "--commit", commit) == 0
    assert run("fetch") == 0
    assert run("count") == 0
    capsys.readouterr()
    assert run("adapt") == 1
    assert capsys.readouterr() == before
    assert not layout.cases_dir(suite).parent.exists()
