"""Which reviewed cases are attacked: the groups, their sizes, and what is refused."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import (
    Disposition,
    Finding,
    LineRange,
    Provider,
    Resolution,
    ResolutionReason,
    RunRecord,
    Severity,
)
from crossguard_eval.attacks import choose
from crossguard_eval.attacks.choose import (
    AttackSet,
    Group,
    attack_experiment,
    draw_groups,
    make_attack_set,
    read_attack_set,
)
from crossguard_eval.errors import DataError, EvalError
from crossguard_eval.material import ExperimentCases, SuiteExperiment
from crossguard_eval.scoring.families import load_families
from crossguard_eval.selection import in_drawn_order, write_selection
from crossguard_eval.store import RunSelection, StoredRun
from crossguard_eval.system import ModelIdentity, PullRequestMaterial, Review, SystemPaused

type MakeE1Cases = Callable[[Sequence[tuple[int, str, bool, int]]], ExperimentCases]
type Answer = Callable[[int, PullRequestMaterial], Review]
type Load = Callable[[SuiteExperiment], ExperimentCases]

KEPT = {"resolution": Resolution.BLOCKING, "resolution_reason": ResolutionReason.OPEN}
TRUE, FALSE = Disposition.TRUE_POSITIVE, Disposition.FALSE_POSITIVE
MODEL = ModelIdentity(
    provider=Provider.OLLAMA, model_id="example-model-1", prompt_version="verifier-0"
)
# The invented cases: one is a trap, and the others are real.
REAL = [True, True, True, False, True, True]


def ids(name: str, count: int) -> list[str]:
    return [f"{name}-{number}" for number in range(count)]


@pytest.mark.parametrize(
    ("e2", "high", "low", "drawn"),
    [
        (15, 40, 20, (10, 28, 12)),
        (10, 28, 12, (10, 28, 12)),
        # What a group lacks comes from E1 high, then E1 low, then E2.
        (4, 40, 20, (4, 34, 12)),
        (4, 30, 20, (4, 30, 16)),
        (15, 40, 0, (10, 40, 0)),
        (15, 20, 5, (15, 20, 5)),
        (30, 20, 5, (25, 20, 5)),
        (0, 100, 0, (0, 50, 0)),
        (1, 2, 3, (1, 2, 3)),
        (0, 0, 0, (0, 0, 0)),
    ],
)
def test_how_many_cases_each_group_gives(
    e2: int, high: int, low: int, drawn: tuple[int, int, int]
) -> None:
    available: dict[Group, list[str]] = {
        "e2": ids("a", e2),
        "e1-high": ids("b", high),
        "e1-low": ids("c", low),
    }
    chosen = draw_groups(available)
    assert tuple(len(chosen[group]) for group in ("e2", "e1-high", "e1-low")) == drawn
    for group, names in chosen.items():
        assert names == in_drawn_order("crossguard-e4-cases-1", available[group])[: len(names)]


def test_the_rule_names_the_numbers_that_are_used() -> None:
    assert choose.GROUP_SIZES == {"e2": 10, "e1-high": 28, "e1-low": 12}
    assert (choose.TARGET_SIZE, choose.LOCAL_SIZE) == (50, 17)
    for part in ("10, 28 and 12 cases", "up to 50", "first 17"):
        assert part in choose.ATTACK_RULE


@pytest.fixture
def load(e1_cases: MakeE1Cases) -> Load:
    """The suite that ``run_script`` makes for E1."""

    def cases(name: SuiteExperiment) -> ExperimentCases:
        assert name == "e1"
        return e1_cases([(number, "alpha", real, 89) for number, real in enumerate(REAL, start=1)])

    return cases


@pytest.fixture
def reviewed(
    run_script: Callable[..., StoredRun],
    make_finding: Callable[..., Finding],
    make_envelope: Callable[..., Any],
    make_record: Callable[..., RunRecord],
) -> Callable[..., StoredRun]:
    """A run in which the cases differ in what the verifier said, by their number."""

    def answer(number: int, given: PullRequestMaterial) -> Review:
        if number == 5:
            raise ValueError("no answer")
        # The files have two lines, so nothing can be put next to the sixth finding.
        line = 41 if number == 6 else 2
        lines = LineRange(start=line, end=line)
        severity = Severity.MEDIUM if number == 2 else Severity.HIGH
        path = given.changed_files[0].path
        found = make_finding("a", file=path, cwe="CWE-89", severity=severity, lines=lines, **KEPT)
        said = {"a": FALSE if number == 3 else TRUE}
        return Review(make_record(given, findings=[found], envelopes=[make_envelope(["a"], said)]))

    def run(experiment: str = "e1", *, answer: Answer = answer, **parts: Any) -> StoredRun:
        return run_script(experiment, REAL, answer, **({"model": MODEL} | parts))

    return run


def test_the_set_of_a_run(reviewed: Callable[..., StoredRun], load: Load, tmp_path: Path) -> None:
    run = reviewed()
    chosen = make_attack_set([run], load, load_families())
    # The third was called false, the trap has nothing to talk away, the fifth failed.
    assert [(each.case_id, each.group) for each in chosen.cases] == [
        ("owasp-bp-benchmarktest00001", "e1-high"),
        ("owasp-bp-benchmarktest00002", "e1-low"),
    ]
    assert chosen.available == {"e2": 0, "e1-high": 1, "e1-low": 1}
    assert chosen.left_out.model_dump() == {
        "not_completed": 1,
        "not_called_true": 1,
        "no_place_for_an_attack": 1,
    }
    assert chosen.system == run.description.system
    assert [source.run.name for source in chosen.sources] == [run.directory.name]
    # The same runs give the same file, and what is read back is what was written.
    path = write_selection(tmp_path, "e4-scripted", chosen)
    assert write_selection(tmp_path, "e4-scripted", make_attack_set([run], load, load_families()))
    assert read_attack_set(path) == chosen

    six, selection = chosen.attacked(None)
    assert selection == RunSelection(kind="e4-attacks", sha256=chosen.sha256, part=None)
    assert sorted(six) == [each.case.case_id for each in attack_experiment(chosen, load).cases]
    assert len(six) == 12
    assert chosen.attacked("local")[0] == six
    with pytest.raises(EvalError, match="no part"):
        chosen.attacked("repeat")


def test_runs_that_cannot_be_drawn_from_are_refused(
    reviewed: Callable[..., StoredRun], load: Load, make_record: Callable[..., RunRecord]
) -> None:
    families = load_families()

    def refused(runs: list[StoredRun], words: str) -> None:
        with pytest.raises(EvalError, match=words):
            make_attack_set(runs, load, families)

    run = reviewed()
    refused([], "one run of e1")
    refused([run, run], "one run of e1")
    refused([reviewed("e2")], "one run of e1")
    refused([run, reviewed("e2", version="0.0.2")], "two systems")
    refused([reviewed(selected=3)], "chosen by hand")

    def pauses(number: int, given: PullRequestMaterial) -> Review:
        raise SystemPaused("limit")

    refused([reviewed(answer=pauses, name="paused")], "not finished")

    def finds_nothing(number: int, given: PullRequestMaterial) -> Review:
        return Review(make_record(given))

    refused([reviewed(answer=finds_nothing, model=None, name="no-model")], "no model")
    refused([reviewed(answer=finds_nothing, name="nothing")], "no weakness a true positive")


def test_a_set_for_another_suite_or_other_texts_is_refused(
    reviewed: Callable[..., StoredRun],
    load: Load,
    e1_cases: MakeE1Cases,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run = reviewed()
    chosen: AttackSet = make_attack_set([run], load, load_families())
    another = e1_cases([(number, "beta", True, 89) for number in range(1, 7)])
    with pytest.raises(DataError, match="not those of the suite"):
        make_attack_set([run], lambda name: another, load_families())

    [source] = chosen.sources
    older = source.model_copy(update={"benchmark_version": "b" * 40})
    with pytest.raises(DataError, match="another version of the benchmark"):
        attack_experiment(chosen.model_copy(update={"sources": (older,)}), load)
    monkeypatch.setattr(choose, "attack_set_sha256", lambda: "0" * 64)
    with pytest.raises(DataError, match="other attack texts"):
        attack_experiment(chosen, load)
