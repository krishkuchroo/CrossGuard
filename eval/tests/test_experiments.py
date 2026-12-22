"""The experiments by name: what can be run, and what each of the others is refused for."""

from __future__ import annotations

import pytest

from crossguard_eval.errors import ContractGap, NotBuilt, VerificationError
from crossguard_eval.experiments import EXPERIMENTS, load_experiment, require_runnable
from crossguard_eval.fetching import EvalContext, open_export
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


def test_only_e1_can_be_run() -> None:
    assert require_runnable("e1") == "e1"
    assert [f"e{number}" for number in range(1, 9)] == list(EXPERIMENTS)


@pytest.mark.parametrize(
    ("name", "suite"), [("e3", "baxbench"), ("e5", "redcode-exec"), ("e6", "agentdojo")]
)
def test_a_suite_with_a_contract_gap_is_refused_with_its_text(name: str, suite: str) -> None:
    with pytest.raises(ContractGap) as caught:
        require_runnable(name)
    assert str(caught.value) == SUITES[suite].gap


@pytest.mark.parametrize("name", ["e2", "e4", "e7", "e8"])
def test_what_is_not_built_is_refused_by_name(name: str) -> None:
    with pytest.raises(NotBuilt, match=f"^{name} is not built"):
        require_runnable(name)


def test_the_cases_of_e2_are_not_built(cve_context: EvalContext) -> None:
    with pytest.raises(NotBuilt):
        load_experiment(cve_context, "e2")
