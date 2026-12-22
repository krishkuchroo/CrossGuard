"""Rows: what one has to say, and what must not be shown as a number."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError

from crossguard_contracts import Provider
from crossguard_eval.scoring.rows import (
    Interval,
    Level,
    Measure,
    Missing,
    NoInterval,
    Row,
    RowMaker,
    Unit,
)
from crossguard_eval.system import ModelIdentity, SystemIdentity

COMMIT = "a" * 40
MODEL = ModelIdentity(
    provider=Provider.OLLAMA, model_id="example-model-1", prompt_version="verifier-0"
)


def maker(
    *, finished: bool = True, model: ModelIdentity | None = MODEL, has_gate: bool = True
) -> RowMaker:
    identity = SystemIdentity(
        name="scripted", version="1", rule_revision="rules-1", model=model, has_gate=has_gate
    )
    return RowMaker(identity, COMMIT, finished)


def changed(row: Row, **values: Any) -> Row:
    return Row.model_validate({name: getattr(row, name) for name in Row.model_fields} | values)


def test_a_row_says_everything_about_its_number() -> None:
    row = maker().progress(Measure.CASES_COMPLETED, 2, 5)
    good = changed(row)
    assert good == row
    interval = Interval(method="wilson", low=0.1, high=0.7)
    wrong: list[tuple[dict[str, Any], str]] = [
        ({"n": None}, "over"),
        ({"missing": Missing.NO_SUCH_CASE}, "either a value or a reason"),
        ({"value": None}, "either a value or a reason"),
        ({"interval": interval}, "either an interval or a reason"),
        ({"no_interval": None}, "either an interval or a reason"),
        ({"value": float("nan")}, "finite"),
        ({"category": "a|b"}, "match pattern"),
        ({"model_id": "a`b"}, "match pattern"),
        ({"benchmark_version": "main"}, "match pattern"),
    ]
    for values, reason in wrong:
        with pytest.raises(ValidationError, match=reason):
            changed(row, **values)
    assert changed(row, interval=interval, no_interval=None).interval == interval
    absent = changed(row, value=None, n=None, missing=Missing.NOT_STATED)
    assert Row.model_validate_json(absent.model_dump_json()) == absent


def test_progress_is_a_count() -> None:
    row = maker().progress(Measure.CASES_FAILED, 0, 5)
    assert (row.value, row.unit, row.k, row.n) == (0, Unit.CASES, 0, 5)
    assert row.no_interval is NoInterval.COUNT


@pytest.mark.parametrize(
    ("unit", "k", "reason"),
    [
        (Unit.CASES, 5, NoInterval.COUNT),
        # There can be more findings than cases, so this is not 5 of 2.
        (Unit.FINDINGS, None, NoInterval.COUNT),
        (Unit.SECONDS, None, NoInterval.MEASUREMENT),
        (Unit.TOKENS, None, NoInterval.MEASUREMENT),
        (Unit.USD, None, NoInterval.MEASUREMENT),
    ],
)
def test_an_amount_says_over_how_many_cases_it_is(
    unit: Unit, k: int | None, reason: NoInterval
) -> None:
    n = 2 if k is None else 9
    row = maker().amount(Measure.SECONDS_MEDIAN, 5, n, unit, stage="scan")
    assert (row.value, row.k, row.n, row.stage) == (5, k, n, "scan")
    assert (row.no_interval, row.missing) == (reason, None)


def test_an_amount_over_no_case_is_missing() -> None:
    row = maker().amount(Measure.SECONDS_MEDIAN, 5, 0, Unit.SECONDS, category="cmdi")
    assert (row.value, row.missing) == (None, Missing.NO_SUCH_CASE)
    assert (row.no_interval, row.category) == (NoInterval.NO_VALUE, "cmdi")


type Make = Callable[[RowMaker, Level | None], Row]


def amount(rows: RowMaker, level: Level | None) -> Row:
    return rows.amount(Measure.SECONDS_MEDIAN, 5, 2, Unit.FINDINGS, level=level)


def amount_over_nothing(rows: RowMaker, level: Level | None) -> Row:
    return rows.amount(Measure.SECONDS_MEDIAN, 5, 0, Unit.FINDINGS, level=level)


def missing(rows: RowMaker, level: Level | None) -> Row:
    return rows.missing(Measure.SECONDS_MEDIAN, Missing.NO_CLAIM, Unit.FINDINGS, level=level)


@pytest.mark.parametrize(
    ("make", "own"),
    [
        (amount, None),
        (amount_over_nothing, Missing.NO_SUCH_CASE),
        (missing, Missing.NO_CLAIM),
    ],
)
def test_the_most_general_reason_wins(make: Make, own: Missing | None) -> None:
    def reason(rows: RowMaker, level: Level | None) -> Missing | None:
        row = make(rows, level)
        assert (row.value is None) == (row.missing is not None)
        return row.missing

    for level in (None, *Level):
        assert reason(maker(), level) is own
        # Whatever else is missing, too.
        bare = maker(finished=False, model=None, has_gate=False)
        assert reason(bare, level) is Missing.RUN_NOT_FINISHED
    assert reason(maker(model=None), Level.DISPOSITION) is Missing.NO_MODEL_STEP
    assert reason(maker(model=None), Level.GATE) is own
    assert reason(maker(has_gate=False), Level.GATE) is Missing.NO_GATE
    assert reason(maker(has_gate=False), Level.DISPOSITION) is own
    assert reason(maker(model=None, has_gate=False), Level.RAW) is own


def test_an_unfinished_run_shows_its_progress() -> None:
    row = maker(finished=False).progress(Measure.CASES_OPEN, 3, 5)
    assert (row.value, row.missing) == (3, None)


def test_every_row_says_what_was_measured() -> None:
    def context(row: Row) -> tuple[str, str, str, str]:
        return row.model_id, row.prompt_version, row.benchmark_version, row.rule_revision

    with_model = ("example-model-1", "verifier-0", COMMIT, "rules-1")
    without = ("none", "none", COMMIT, "rules-1")
    rows = maker()
    assert context(rows.progress(Measure.CASES_OPEN, 0, 5)) == with_model
    for make in (amount, amount_over_nothing, missing):
        for level in (None, Level.DISPOSITION, Level.GATE):
            assert context(make(rows, level)) == with_model
            assert context(make(maker(model=None), level)) == without
        # The scanners alone.
        assert context(make(rows, Level.RAW)) == without
