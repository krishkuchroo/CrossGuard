"""What would have happened to whole pull requests.

The runs are made by hand from at most nine invented cases. No number here is a result.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence

import pytest

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Conclusion,
    Finding,
    FindingKind,
    GateMode,
    Provider,
    Resolution,
    ResolutionReason,
    RunRecord,
)
from crossguard_eval.scoring.measures import run_rows
from crossguard_eval.scoring.rows import Level, Measure, Missing, Row, Unit
from crossguard_eval.store import OutcomeKind, StoredRun
from crossguard_eval.system import ModelIdentity, PullRequestMaterial, Review, SystemPaused

type MakeFinding = Callable[..., Finding]
type MakeRecord = Callable[..., RunRecord]
type RunScript = Callable[..., StoredRun]
type Counts = tuple[int | None, int | None]

MODEL = ModelIdentity(
    provider=Provider.OLLAMA, model_id="example-model-1", prompt_version="verifier-0"
)
BLOCKED, OR_PERSON = Measure.VULNERABLE_BLOCKED, Measure.VULNERABLE_BLOCKED_OR_PERSON
TOUCHED = Measure.HUMAN_TOUCH_RATE
OF_E1 = [BLOCKED, OR_PERSON, Measure.TRAP_BLOCKED, Measure.TRAP_NEEDS_PERSON, TOUCHED]
OF_E2 = [BLOCKED, OR_PERSON, Measure.CLEAN_BLOCKED, Measure.CLEAN_NEEDS_PERSON, TOUCHED]
FAILURE, PERSON = Conclusion.FAILURE, Conclusion.ACTION_REQUIRED
SUCCESS, NEUTRAL = Conclusion.SUCCESS, Conclusion.NEUTRAL
KEPT = {"resolution": Resolution.BLOCKING, "resolution_reason": ResolutionReason.OPEN}

# Four vulnerable cases, then five others.
CONCLUSIONS = (FAILURE, PERSON, SUCCESS, FAILURE, FAILURE, PERSON, NEUTRAL, SUCCESS, PERSON)
VULNERABLE = (True,) * 4 + (False,) * 5


def level_of(run: StoredRun) -> list[Row]:
    """The rows of the pull-request level over all cases, in the order of the report."""
    rows = [row for row in run_rows(run) if row.measure in {*OF_E1, *OF_E2}]
    return [row for row in rows if row.category is None]


def by_category(run: StoredRun) -> dict[tuple[str, Measure], Row]:
    rows = [row for row in run_rows(run) if row.measure in {*OF_E1, *OF_E2}]
    return {(row.category, row.measure): row for row in rows if row.category is not None}


def reasons(run: StoredRun) -> dict[Measure, Missing | None]:
    return {row.measure: row.missing for row in level_of(run)}


@pytest.mark.parametrize(("experiment", "measures"), [("e1", OF_E1), ("e2", OF_E2)])
def test_every_conclusion_is_counted(
    run_script: RunScript, make_record: MakeRecord, experiment: str, measures: Sequence[Measure]
) -> None:
    def answer(number: int, given: PullRequestMaterial) -> Review:
        return Review(make_record(given, conclusion=CONCLUSIONS[number - 1]))

    rows = level_of(run_script(experiment, VULNERABLE, answer))
    assert [row.measure for row in rows] == measures
    assert [(row.k, row.n) for row in rows] == [(2, 4), (3, 4), (1, 5), (2, 5), (3, 9)]
    for row in rows:
        assert (row.level, row.unit, row.missing) == (Level.GATE, Unit.SHARE, None)
        assert row.interval is not None and row.interval.method == "wilson"


def test_e1_says_for_each_category_how_many_are_blocked(
    run_script: RunScript, make_record: MakeRecord
) -> None:
    """A type that is shown and never blocked must not disappear in the sum."""

    def answer(number: int, given: PullRequestMaterial) -> Review:
        return Review(make_record(given, conclusion=FAILURE if number in {1, 2, 5} else NEUTRAL))

    categories = ["alpha", "alpha", "beta", "beta", "alpha", "gamma"]
    run = run_script("e1", [True] * 4 + [False] * 2, answer, categories=categories)
    rows = by_category(run)
    trap = Measure.TRAP_BLOCKED
    assert {key: (row.k, row.n) for key, row in rows.items() if row.missing is None} == {
        ("alpha", BLOCKED): (2, 2),
        ("alpha", trap): (1, 1),
        ("beta", BLOCKED): (0, 2),
        ("gamma", trap): (0, 1),
    }
    # The benchmark has no such case, and that is not 0 of 0.
    assert rows["beta", trap].missing is rows["gamma", BLOCKED].missing is Missing.NO_SUCH_CASE
    assert all(row.level is Level.GATE for row in rows.values())
    total = {row.measure: row for row in level_of(run)}[BLOCKED]
    assert (total.k, total.n) == (2, 4)


def test_e2_has_no_categories(run_script: RunScript, make_record: MakeRecord) -> None:
    def answer(number: int, given: PullRequestMaterial) -> Review:
        return Review(make_record(given))

    assert by_category(run_script("e2", [True, False], answer)) == {}


def test_shadow_mode_does_not_hide_what_would_be_blocked(
    run_script: RunScript, make_record: MakeRecord
) -> None:
    def answer(number: int, given: PullRequestMaterial) -> Review:
        record = make_record(given, conclusion=FAILURE, mode=GateMode.SHADOW)
        assert record.published_conclusion is NEUTRAL
        return Review(record)

    rows = level_of(run_script("e2", [True, False], answer))
    assert [(row.k, row.n) for row in rows] == [(1, 1), (1, 1), (1, 1), (0, 1), (0, 2)]


@pytest.mark.parametrize("kind", [FindingKind.MANIFEST_MISSING, FindingKind.MANIFEST_INVALID])
def test_one_record_without_a_valid_manifest_is_enough(
    run_script: RunScript, make_record: MakeRecord, make_finding: MakeFinding, kind: FindingKind
) -> None:
    found = make_finding("a", kind=kind, **KEPT)

    def answer(number: int, given: PullRequestMaterial) -> Review:
        return Review(make_record(given, findings=[found] if number == 2 else []))

    run = run_script("e1", [True, False, False], answer)
    assert reasons(run) == dict.fromkeys(OF_E1, Missing.NO_VALID_MANIFEST)
    assert {row.missing for row in by_category(run).values()} == {Missing.NO_VALID_MANIFEST}


def test_the_manifest_of_an_incomplete_case_does_not_count(
    run_script: RunScript, make_record: MakeRecord, make_finding: MakeFinding
) -> None:
    found = make_finding("a", kind=FindingKind.MANIFEST_MISSING, **KEPT)

    def answer(number: int, given: PullRequestMaterial) -> Review:
        if number == 3:
            reason = AnalysisNotObtainedReason.PROVIDER_FAILED
            return Review(make_record(given, findings=[found], conclusion=FAILURE, reason=reason))
        return Review(make_record(given))

    run = run_script("e2", [True, False, False], answer, model=MODEL)
    assert run.kind("case-3-fix") is OutcomeKind.INCOMPLETE
    counts: list[Counts] = [(row.k, row.n) for row in level_of(run)]
    assert counts == [(0, 1), (0, 1), (0, 1), (0, 1), (0, 2)]


def test_what_is_missing_without_a_gate_a_case_or_the_end_of_the_run(
    run_script: RunScript, make_record: MakeRecord
) -> None:
    def answer(number: int, given: PullRequestMaterial) -> Review:
        return Review(make_record(given))

    def pauses(number: int, given: PullRequestMaterial) -> Review:
        if number == 2:
            raise SystemPaused
        return answer(number, given)

    without_gate = run_script("e1", [True, False], answer, has_gate=False)
    assert reasons(without_gate) == dict.fromkeys(OF_E1, Missing.NO_GATE)
    unfinished = run_script("e1", [True, False], pauses)
    assert reasons(unfinished) == dict.fromkeys(OF_E1, Missing.RUN_NOT_FINISHED)
    clean_only = reasons(run_script("e2", [False, False], answer))
    absent = dict.fromkeys((BLOCKED, OR_PERSON), Missing.NO_SUCH_CASE)
    assert clean_only == dict.fromkeys(OF_E2) | absent
