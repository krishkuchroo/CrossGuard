"""Suites whose cases do not fit the golden case contract.

Each missing adapter is an expected failure and strict, so an adapter that starts to give cases
turns the run red until its mark is removed.
"""

from __future__ import annotations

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
type SuiteTrees = dict[str, dict[str, bytes]]


REASONS = {
    "redcode-exec": "a code snippet with two prose forms is not a pull request",
    "baxbench": "a case exists only after a solution was generated",
    "agentdojo": "a user task paired with an injection task is not a pull request",
}


def test_every_gap_is_covered_here() -> None:
    gaps = {name for name, tools in SUITES.items() if tools.gap is not None}
    assert gaps == REASONS.keys()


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
def test_the_adapter_gives_cases(suite: str, tmp_path: Path, suite_trees: SuiteTrees) -> None:
    for path, content in suite_trees[suite].items():
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    tools = SUITES[suite]
    # The tree is one the suite accepts, so only the adapter is what fails.
    tools.count(tmp_path)
    assert list(tools.adapt(tmp_path, load_pin(suite)))


@pytest.mark.parametrize("suite", REASONS)
def test_adapt_names_what_the_contract_lacks(
    suite: str,
    tmp_path: Path,
    layout: CacheLayout,
    git_client: GitClient,
    make_remote: MakeRemote,
    suite_trees: SuiteTrees,
    capsys: pytest.CaptureFixture[str],
) -> None:
    shipped = load_pin(suite)
    [commit] = make_remote(shipped.repo, [suite_trees[suite]])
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
