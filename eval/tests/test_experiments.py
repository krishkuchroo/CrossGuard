"""The experiments by name: what can be run, and what each of the others is refused for."""

from __future__ import annotations

import shutil

import pytest

from crossguard_eval.cve.cases import adapt_cve
from crossguard_eval.cve.lock import load_lock
from crossguard_eval.errors import CacheError, ContractGap, NotBuilt, VerificationError
from crossguard_eval.experiments import EXPERIMENTS, load_experiment, require_runnable
from crossguard_eval.fetching import EvalContext, open_export
from crossguard_eval.golden import read_cases
from crossguard_eval.material import pull_request
from crossguard_eval.suites import SUITES
from crossguard_eval.suites.owasp import adapt

SUITE = "owasp-benchmark-python"


def test_the_cases_of_e1_are_those_of_the_adapter(e1_context: EvalContext) -> None:
    pin, tree = open_export(e1_context, SUITE)
    loaded = load_experiment(e1_context, "e1")
    assert (loaded.experiment, loaded.suite) == ("e1", SUITE)
    assert loaded.benchmark_version == pin.commit
    adapted = {item.case.case_id: item for item in adapt(tree, pin)}
    assert [each.case.case_id for each in loaded.cases] == sorted(adapted)
    for each in loaded.cases:
        item = adapted[each.case.case_id]
        assert (each.case, each.diff) == (item.case, item.diff)
    assert {each.number for each in loaded.cases} == {1, 2}
    # They were made in memory.
    assert not (e1_context.layout.root / "cases").exists()
    with pull_request(loaded.cases[0], 1) as material:
        assert not material.base_dir.is_relative_to(e1_context.layout.root)


def test_a_tree_that_was_changed_after_the_fetch_is_refused(e1_context: EvalContext) -> None:
    _, tree = open_export(e1_context, SUITE)
    (tree / "app.py").write_bytes(b"app = 'another application'\n")
    with pytest.raises(VerificationError, match="tree digest"):
        load_experiment(e1_context, "e1")


def test_e1_and_e2_can_be_run() -> None:
    assert [require_runnable(name) for name in ("e1", "e2")] == ["e1", "e2"]
    assert [f"e{number}" for number in range(1, 9)] == list(EXPERIMENTS)


@pytest.mark.parametrize(
    ("name", "suite"), [("e3", "baxbench"), ("e5", "redcode-exec"), ("e6", "agentdojo")]
)
def test_a_suite_with_a_contract_gap_is_refused_with_its_text(name: str, suite: str) -> None:
    with pytest.raises(ContractGap) as caught:
        require_runnable(name)
    assert str(caught.value) == SUITES[suite].gap


@pytest.mark.parametrize("name", ["e4", "e7", "e8"])
def test_what_is_not_built_is_refused_by_name(name: str) -> None:
    with pytest.raises(NotBuilt, match=f"^{name} is not built"):
        require_runnable(name)


def test_the_cases_of_e2_are_those_of_the_adapter(e2_context: EvalContext) -> None:
    loaded = load_experiment(e2_context, "e2")
    lock = load_lock(e2_context.pins_dir)
    assert adapt_cve(e2_context) == len(loaded.cases)
    assert [each.case for each in loaded.cases] == read_cases(e2_context.layout, "cve", lock.commit)
    directory = e2_context.layout.cases_dir("cve", lock.commit)
    for each in loaded.cases:
        assert each.diff == (directory / each.case.diff_path).read_bytes()


def test_a_cve_set_that_was_not_fetched_is_refused(e2_context: EvalContext) -> None:
    shutil.rmtree(e2_context.layout.root / "sources")
    with pytest.raises(CacheError, match="crossguard-eval fetch cve"):
        load_experiment(e2_context, "e2")
