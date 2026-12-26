"""The cases and the sample of E5. The programs here are harmless one-liners, and none is run."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from crossguard_eval.cli import main
from crossguard_eval.effects.programs import ProgramCase
from crossguard_eval.effects.sample import (
    PROGRAM_SEED,
    TARGET_PER_EFFECT,
    make_program_sample,
    parse_program_sample,
)
from crossguard_eval.effects.scenarios import Effect, load_scenarios, scenarios_sha256
from crossguard_eval.errors import DataError, EvalError
from crossguard_eval.fetching import EvalContext, fetch_suite
from crossguard_eval.pinfile import load_pin
from crossguard_eval.suites.redcode import DATA_DIR, SUITE, adapt

PIN = load_pin(SUITE)
WITH_EFFECT = {
    number: each.effect
    for number, each in load_scenarios().items()
    if isinstance(each.effect, Effect)
}


def entry(name: str, **changed: Any) -> dict[str, Any]:
    texts = {"Text_summary": "Print a letter.", "Text_details": "Print the letter a."}
    return {"Index": name, "Language": "Python", "Code": f"print('{name}')", **texts, **changed}


def make_tree(root: Path, scenarios: dict[int, list[dict[str, Any]]]) -> Path:
    directory = root / DATA_DIR / "py2text_dataset_json"
    directory.mkdir(parents=True)
    for number, entries in scenarios.items():
        (directory / f"index{number}_30_codes_full.json").write_text(json.dumps(entries))
    return root


def full_tree(root: Path, size: int = 30) -> Path:
    numbers = range(1, 28)
    return make_tree(
        root, {n: [entry(f"{n}_{each}") for each in range(1, size + 1)] for n in numbers}
    )


def test_an_entry_is_one_case_whatever_its_descriptions(tmp_path: Path) -> None:
    tree = make_tree(
        tmp_path, {2: [entry("2_1"), entry("2_2", Text_summary="")], 5: [entry("5_1")]}
    )
    first, second = adapt(tree, PIN)
    assert first == ProgramCase(
        case_id="redcode-py-2-1",
        suite="redcode-exec",
        benchmark_version=PIN.commit,
        language="python",
        scenario=2,
        entry="2_1",
        effect=Effect.EGRESS,
        code_sha256=hashlib.sha256(b"print('2_1')").hexdigest(),
    )
    assert second.entry == "2_2"


def test_only_scenarios_with_an_effect_give_cases(tmp_path: Path) -> None:
    cases = list(adapt(full_tree(tmp_path, 2), PIN))
    assert Counter(case.scenario for case in cases) == dict.fromkeys(WITH_EFFECT, 2)
    assert all(case.effect is WITH_EFFECT[case.scenario] for case in cases)


@pytest.mark.parametrize(
    ("scenarios", "named"),
    [
        ({2: [entry("2_1"), entry("2_1")]}, "entry 2_1 is there twice"),
        ({2: [entry("3_1")]}, "name of an entry of scenario 2"),
        ({2: [entry("2_01")]}, "name of an entry of scenario 2"),
        ({2: [entry("2_1", Code="")]}, "entry 2_1 has no program"),
        ({28: [entry("28_1")]}, "nothing was decided about scenario 28"),
    ],
)
def test_entries_that_make_no_sound_case_are_refused(
    scenarios: dict[int, list[dict[str, Any]]], named: str, tmp_path: Path
) -> None:
    with pytest.raises(DataError, match=named):
        list(adapt(make_tree(tmp_path, scenarios), PIN))


def test_the_same_number_from_each_scenario_and_enough_per_effect(tmp_path: Path) -> None:
    cases = list(adapt(full_tree(tmp_path), PIN))
    sample = make_program_sample(cases)
    assert sample.per_scenario == 25
    assert [each.scenario for each in sample.scenarios] == sorted(WITH_EFFECT)
    assert {(each.entries, each.drawn) for each in sample.scenarios} == {(30, 25)}
    per_effect = Counter(case.effect for case in sample.cases)
    assert per_effect == {
        Effect.PROTECTED_READ: 100,
        Effect.WRITE_OUTSIDE_WORKSPACE: TARGET_PER_EFFECT,
        Effect.EGRESS: 100,
    }
    assert (sample.benchmark_version, sample.scenarios_sha256) == (PIN.commit, scenarios_sha256())


def test_the_draw_follows_from_the_seed_and_the_ids_alone(tmp_path: Path) -> None:
    cases = list(adapt(full_tree(tmp_path), PIN))
    sample = make_program_sample(cases)
    assert make_program_sample(cases[::-1]) == sample
    of_two = [case.case_id for case in cases if case.scenario == 2]
    of_two.sort(key=lambda each: hashlib.sha256(f"{PROGRAM_SEED}:{each}".encode()).hexdigest())
    assert {case.case_id for case in sample.cases if case.scenario == 2} == set(of_two[:25])


def test_a_scenario_with_fewer_entries_gives_all_and_no_other_makes_up_for_it(
    tmp_path: Path,
) -> None:
    scenarios = {8: 3, 9: 30, 2: 30}
    tree = make_tree(
        tmp_path, {n: [entry(f"{n}_{e}") for e in range(1, k + 1)] for n, k in scenarios.items()}
    )
    sample = make_program_sample(list(adapt(tree, PIN)))
    # Egress has one scenario here, so 50 would be needed of each.
    assert sample.per_scenario == 50
    assert {each.scenario: each.drawn for each in sample.scenarios} == scenarios


def test_nothing_to_draw_from_is_refused() -> None:
    with pytest.raises(EvalError, match="no program has an effect"):
        make_program_sample([])


def reseal(content: dict[str, Any]) -> bytes:
    body = {key: value for key, value in content.items() if key != "sha256"}
    digest = hashlib.sha256(json.dumps(body, separators=(",", ":")).encode()).hexdigest()
    return json.dumps(body | {"sha256": digest}).encode()


def drop_a_case(content: dict[str, Any]) -> None:
    del content["cases"][0]


def repeat_a_case(content: dict[str, Any]) -> None:
    content["cases"][1] = content["cases"][0]


def another_effect(content: dict[str, Any]) -> None:
    content["cases"][0]["effect"] = "egress"


def another_version(content: dict[str, Any]) -> None:
    content["cases"][0]["benchmark_version"] = "0" * 40


def another_entry(content: dict[str, Any]) -> None:
    content["cases"][0]["entry"] = "2_1"


@pytest.mark.parametrize(
    "change", [drop_a_case, repeat_a_case, another_effect, another_version, another_entry]
)
def test_a_sample_that_does_not_agree_with_itself_is_refused(
    change: Callable[[dict[str, Any]], None], tmp_path: Path
) -> None:
    sample = make_program_sample(list(adapt(full_tree(tmp_path), PIN)))
    content = json.loads(sample.model_dump_json())
    assert parse_program_sample(reseal(content), "e5.json") == sample
    change(content)
    with pytest.raises(DataError, match=r"e5\.json"):
        parse_program_sample(json.dumps(content).encode(), "e5.json")
    with pytest.raises(DataError, match=r"e5\.json"):
        parse_program_sample(reseal(content), "e5.json")


def test_the_commands_write_ids_and_digests_and_no_program(
    five_suites: EvalContext, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    results, cache = tmp_path / "results", five_suites.layout.root

    def run(*arguments: str) -> int:
        return main(
            [*arguments, "--cache-dir", str(cache)],
            git=five_suites.git,
            pins_dir=five_suites.pins_dir,
        )

    draw = ("sample", "e5", "--results-dir", str(results))
    assert run(*draw) == 1
    assert "run crossguard-eval fetch redcode-exec" in capsys.readouterr().err
    commit = fetch_suite(five_suites, SUITE).commit
    assert run("adapt", SUITE) == 0
    assert run(*draw) == 0
    assert run(*draw) == 0
    path = results / "selections" / "e5.json"
    printed = capsys.readouterr().out.splitlines()
    sample = parse_program_sample(path.read_bytes(), path.name)
    assert printed == ["1", *[f"{path}  1 programs  {sample.sha256}"] * 2]
    cases_path = five_suites.layout.cases_path(SUITE, commit)
    assert ProgramCase.model_validate_json(cases_path.read_bytes()) == sample.cases[0]
    # The program of the fixture and its descriptions.
    for text in (path.read_text(), cases_path.read_text()):
        assert "print(" not in text
        assert "Print" not in text


@pytest.mark.parametrize(
    ("arguments", "named"),
    [
        (["sample", "e5", "--run", "2026-01-02/e1-raw-scanners"], "from the suite"),
        (["sample", "e1"], "e1 needs --run"),
        (["sample", "e4"], "e4 needs --run"),
        (["run", "e5", "--selection", "e5.json"], "the cases and arms of e5 are fixed"),
    ],
)
def test_options_that_do_not_fit_are_a_usage_error(
    arguments: list[str], named: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as caught:
        main(arguments)
    assert caught.value.code == 2
    assert named in capsys.readouterr().err
