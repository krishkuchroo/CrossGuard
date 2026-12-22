"""The sample of E1: which cases are drawn, and what a file that holds them has to be."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import Finding, FindingKind, RunRecord
from crossguard_eval.errors import DataError, EvalError
from crossguard_eval.material import ExperimentCases
from crossguard_eval.runner import run_cases
from crossguard_eval.scoring.families import load_families
from crossguard_eval.selection import (
    PARTS,
    SAMPLE_RULE,
    E1Sample,
    Stratum,
    chosen_cases,
    draw,
    in_drawn_order,
    make_e1_sample,
    read_e1_sample,
    write_selection,
)
from crossguard_eval.store import RunSelection, StoredRun, create_run, describe_run
from crossguard_eval.system import PullRequestMaterial, Review, System

type MakeE1Cases = Callable[[Sequence[tuple[int, str, bool, int]]], ExperimentCases]
type MakeFinding = Callable[..., Finding]
type MakeRecord = Callable[..., RunRecord]
type MakeScripted = Callable[..., System]
type RawRun = Callable[..., StoredRun]

FAMILIES = load_families()


def case_id(number: int) -> str:
    return f"owasp-bp-benchmarktest{number:05}"


@pytest.fixture
def raw_run(
    tmp_path: Path,
    e1_cases: MakeE1Cases,
    make_finding: MakeFinding,
    make_record: MakeRecord,
    make_scripted: MakeScripted,
) -> RawRun:
    """Six cases in two categories. The scanners flag 1, 2, 4 and 5, and a tool fails on 6."""

    def run(
        *, turned: bool = False, selected: int = 6, stop: int | None = None, **identity: Any
    ) -> StoredRun:
        rows = [
            (number, "alpha" if number < 4 else "beta", (number % 2 == 1) is not turned, 89)
            for number in range(1, 7)
        ]
        cases = e1_cases(rows)

        def answer(pull_request: PullRequestMaterial) -> Review:
            path = pull_request.changed_files[0].path
            number = int(path.removesuffix(".py")[-5:])
            if number == stop:
                raise KeyboardInterrupt
            findings = [make_finding(f"f{number}", file=path, cwe="CWE-89")]
            if number == 3:
                findings = []
            if number == 6:
                kind = FindingKind.TOOL_ERROR
                findings.append(make_finding("t", kind=kind, file=None, lines=None, cwe=None))
            return Review(make_record(pull_request, findings=findings))

        given = {"name": "raw-scanners", "has_gate": False} | identity
        system = make_scripted(answer, **given)
        description = describe_run(cases, cases.cases[:selected], system.identity, date(2026, 1, 2))
        stored = create_run(tmp_path / "results", description)
        try:
            run_cases(stored, cases, system, lambda line: None)
        except KeyboardInterrupt:
            assert stop is not None
        return stored

    return run


def test_the_order_of_a_draw_follows_from_the_seed_and_the_ids() -> None:
    ids = ["c", "a", "b", "a"]
    by_hand = sorted("abc", key=lambda each: hashlib.sha256(f"seed-1:{each}".encode()).hexdigest())
    assert in_drawn_order("seed-1", ids) == by_hand == in_drawn_order("seed-1", ids[::-1])
    # Worked out once: an edit of the rule after a run of the scanners is seen here.
    assert in_drawn_order("crossguard-e1-sample-1", "abcdef") == list(FIXED_ORDER)


FIXED_ORDER = "adfcbe"


def test_a_large_set_is_drawn_by_the_share_of_each_category() -> None:
    def ids(name: str, size: int) -> list[str]:
        return [f"{name}-{number}" for number in range(size)]

    flagged = {"beta": ids("b", 199), "alpha": ids("a", 400), "gamma": ids("c", 1)}
    strata, chosen = draw(flagged)
    assert strata == (
        Stratum(category="alpha", flagged=400, drawn=200),
        Stratum(category="beta", flagged=199, drawn=100),
        Stratum(category="gamma", flagged=1, drawn=1),
    )
    assert len(chosen) == 301
    assert list(chosen) == sorted(set(chosen))
    first = in_drawn_order("crossguard-e1-sample-1", flagged["beta"])[:100]
    assert {each for each in chosen if each.startswith("b-")} == set(first)


def test_300_flagged_cases_are_all_taken() -> None:
    ids = [f"a-{number}" for number in range(299)]
    strata, chosen = draw({"alpha": ids, "beta": ["b"]})
    assert [each.drawn for each in strata] == [299, 1]
    assert len(chosen) == 300


def test_the_sample_of_a_run(raw_run: RawRun) -> None:
    run = raw_run()
    sample = make_e1_sample(run, FAMILIES)
    assert sample.case_ids == tuple(case_id(number) for number in (1, 2, 4, 5))
    assert sample.strata == (
        Stratum(category="alpha", flagged=2, drawn=2),
        Stratum(category="beta", flagged=2, drawn=2),
    )
    assert sample.not_completed == 1
    assert sample.rule == SAMPLE_RULE
    assert sample.benchmark_version == run.description.benchmark_version
    assert (sample.source.name, sample.source.system.name) == ("e1-raw-scanners", "raw-scanners")
    assert sample.parts == {"repeat": sample.case_ids, "cheaper": sample.case_ids}
    assert {name: size for name, (size, _) in PARTS.items()} == {"repeat": 50, "cheaper": 100}
    assert make_e1_sample(run, FAMILIES).model_dump_json() == sample.model_dump_json()


def test_the_draw_does_not_see_which_cases_are_real(raw_run: RawRun) -> None:
    one, other = make_e1_sample(raw_run(), FAMILIES), make_e1_sample(raw_run(turned=True), FAMILIES)
    assert one.source.cases_sha256 != other.source.cases_sha256
    assert (one.case_ids, one.strata, one.parts) == (other.case_ids, other.strata, other.parts)


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"name": "scripted"}, "a run of e1 with raw-scanners"),
        ({"selected": 5}, "over the whole suite"),
        ({"stop": 4}, "is not finished"),
    ],
)
def test_no_sample_from_another_run(changes: dict[str, Any], reason: str, raw_run: RawRun) -> None:
    with pytest.raises(EvalError, match=reason):
        make_e1_sample(raw_run(**changes), FAMILIES)


def test_a_file_is_written_once(raw_run: RawRun, tmp_path: Path) -> None:
    sample = make_e1_sample(raw_run(), FAMILIES)
    path = write_selection(tmp_path, "e1", sample)
    assert path == tmp_path / "selections" / "e1.json"
    before = path.read_bytes()
    assert write_selection(tmp_path, "e1", sample) == path
    assert path.read_bytes() == before
    assert read_e1_sample(path) == sample
    other = make_e1_sample(raw_run(turned=True), FAMILIES)
    with pytest.raises(EvalError, match="not replaced"):
        write_selection(tmp_path, "e1", other)
    assert path.read_bytes() == before


def test_an_edited_file_is_refused(raw_run: RawRun, tmp_path: Path) -> None:
    path = write_selection(tmp_path, "e1", make_e1_sample(raw_run(), FAMILIES))
    content = json.loads(path.read_bytes())
    content["case_ids"] = content["case_ids"][1:]
    path.write_text(json.dumps(content))
    with pytest.raises(DataError):
        read_e1_sample(path)


def test_what_a_run_says_about_its_selection(raw_run: RawRun) -> None:
    sample = make_e1_sample(raw_run(), FAMILIES)
    small = sample.model_copy(update={"parts": {"repeat": sample.case_ids[:1]}})

    def chosen(part: str | None, version: str = sample.benchmark_version) -> tuple[Any, Any]:
        return chosen_cases(small, part, version)

    def named(part: str | None) -> RunSelection:
        return RunSelection(kind="e1-sample", sha256=sample.sha256, part=part)

    assert chosen(None) == (sample.case_ids, named(None))
    assert chosen("repeat") == (sample.case_ids[:1], named("repeat"))
    with pytest.raises(EvalError, match="no part other"):
        chosen("other")
    with pytest.raises(DataError, match="another version"):
        chosen(None, "b" * 40)


def test_a_part_with_a_foreign_case_is_refused(raw_run: RawRun) -> None:
    sample = make_e1_sample(raw_run(), FAMILIES)
    content = sample.model_dump(mode="json", exclude={"sha256"})
    content["parts"]["repeat"] = ["elsewhere"]
    unsealed = json.dumps(content, separators=(",", ":"))
    content["sha256"] = hashlib.sha256(unsealed.encode()).hexdigest()
    with pytest.raises(ValueError, match="not in the sample"):
        E1Sample.model_validate_json(json.dumps(content))
