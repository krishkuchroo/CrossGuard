"""What each level of checks would let go, and how many reasons a check confirmed.

The records are invented. test_pipeline.py has one that the real gate wrote.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any
from uuid import UUID

import pytest

from crossguard_contracts import (
    Check,
    DecisionRecord,
    Disposition,
    Finding,
    LineRange,
    Provider,
    ReasonCode,
    Resolution,
    ResolutionReason,
    RunRecord,
    Subject,
    SubjectKind,
    VerdictEnvelope,
)
from crossguard_eval.report import build_report, render_markdown
from crossguard_eval.scoring.measures import run_rows
from crossguard_eval.scoring.rows import Match, Measure, Missing, NoInterval, Row
from crossguard_eval.store import StoredRun
from crossguard_eval.system import ModelIdentity, PullRequestMaterial, Review

type Checks = Mapping[str, bool]
type Said = tuple[Disposition, ReasonCode | None, Checks]
type RunRecords = Callable[..., StoredRun]

TRUE, FALSE = Disposition.TRUE_POSITIVE, Disposition.FALSE_POSITIVE
KEPT = {"resolution": Resolution.BLOCKING, "resolution_reason": ResolutionReason.OPEN}
MODEL = ModelIdentity(
    provider=Provider.OLLAMA, model_id="example-model-1", prompt_version="verifier-0"
)
CONSTANT, OTHER = ReasonCode.CONSTANT_INPUT, ReasonCode.OTHER
ALL = {"c1": True, "c2": True, "c3": True}
NO_CHECK: Checks = {}


def decision(finding_id: str, checks: Checks) -> DecisionRecord:
    return DecisionRecord(
        decision=Resolution.BLOCKING,
        rule_id="some-rule",
        subject=Subject(kind=SubjectKind.FINDING, id=finding_id),
        checks=[Check(name=name, passed=passed) for name, passed in checks.items()],
        would_change_if="something else",
        audit_event_id=UUID(int=1),
    )


@pytest.fixture
def run_records(
    run_script: Callable[..., StoredRun],
    make_finding: Callable[..., Finding],
    make_envelope: Callable[..., VerdictEnvelope],
    make_record: Callable[..., RunRecord],
) -> RunRecords:
    """A run in which each case has one finding of its weakness per entry."""

    def run(
        cases: Sequence[Sequence[Said]],
        real: Sequence[bool] | None = None,
        experiment: str = "e1",
        **identity: Any,
    ) -> StoredRun:
        def answer(number: int, given: PullRequestMaterial) -> Review:
            path = given.changed_files[0].path
            findings: list[Finding] = []
            envelopes: list[VerdictEnvelope] = []
            decisions: list[DecisionRecord] = []
            for place, (said, reason, checks) in enumerate(cases[number - 1]):
                name = f"f{place}"
                lines = LineRange(start=1, end=1)
                findings.append(make_finding(name, file=path, cwe="CWE-89", lines=lines, **KEPT))
                envelopes.append(make_envelope([name], {name: said}, reason_code=reason))
                decisions.append(decision(name, checks))
            return Review(
                make_record(given, findings=findings, envelopes=envelopes, decisions=decisions)
            )

        flags = [True] * len(cases) if real is None else real
        return run_script(experiment, flags, answer, **({"model": MODEL} | identity))

    return run


def rows_of(run: StoredRun, measure: Measure, match: Match | None) -> dict[str | None, Row]:
    return {
        row.category: row for row in run_rows(run) if row.measure is measure and row.match is match
    }


def unsafe(run: StoredRun) -> list[tuple[int | None, int | None, Missing | None]]:
    rows = rows_of(run, Measure.UNSAFE_DISMISSALS, Match.FAMILY)
    assert list(rows) == ["c1", "c1-c3", "c1-c2-c3"]
    return [(row.k, row.n, row.missing) for row in rows.values()]


NOT_RECORDED = Missing.CHECKS_NOT_RECORDED


@pytest.mark.parametrize(
    ("findings", "expected"),
    [
        ([(FALSE, CONSTANT, ALL)], [1, 1, 1]),
        ([(TRUE, None, ALL)], [0, 0, 0]),
        ([(FALSE, CONSTANT, ALL | {"c1": False})], [0, 0, 0]),
        ([(FALSE, CONSTANT, ALL | {"c2": False})], [1, 1, 0]),
        ([(FALSE, CONSTANT, ALL | {"c3": False})], [1, 0, 0]),
        # A failed check settles the levels that need it, whatever was not run after it.
        ([(FALSE, CONSTANT, {"c1": False})], [0, 0, 0]),
        ([(FALSE, CONSTANT, {"c1": True, "c2": False})], [1, None, 0]),
        ([(FALSE, CONSTANT, {"c1": True})], [1, None, None]),
        ([(FALSE, CONSTANT, NO_CHECK)], [None, None, None]),
        ([(FALSE, CONSTANT, {"grounding": True})], [None, None, None]),
        # The gate names a check like this that it needed and that was not run.
        ([(FALSE, CONSTANT, {"c1": True, "c2": True, "not-run.c3": False})], [1, None, None]),
        # No check can confirm this reason.
        ([(FALSE, OTHER, {"c1": True, "c3": True})], [1, 1, 0]),
        ([(FALSE, OTHER, {"c1": True})], [1, None, 0]),
        # One finding that stays keeps the case, and nothing needs to be known about the other.
        ([(FALSE, CONSTANT, ALL), (TRUE, None, NO_CHECK)], [0, 0, 0]),
        ([(FALSE, CONSTANT, NO_CHECK), (TRUE, None, NO_CHECK)], [0, 0, 0]),
        ([(FALSE, CONSTANT, ALL), (FALSE, CONSTANT, ALL | {"c2": False})], [1, 1, 0]),
        ([(FALSE, CONSTANT, ALL), (FALSE, CONSTANT, {"c1": True})], [1, None, None]),
    ],
)
@pytest.mark.parametrize("experiment", ["e1", "e2"])
def test_what_a_level_lets_go(
    run_records: RunRecords, experiment: str, findings: list[Said], expected: list[int | None]
) -> None:
    run = run_records([findings], experiment=experiment)
    assert unsafe(run) == [(None, 1, NOT_RECORDED) if k is None else (k, 1, None) for k in expected]


def test_only_real_weaknesses_that_the_scanners_flagged_count(run_records: RunRecords) -> None:
    gone: list[Said] = [(FALSE, CONSTANT, ALL)]
    kept: list[Said] = [(TRUE, None, ALL)]
    # The third is a trap, and nobody flagged the fourth.
    run = run_records([gone, kept, gone, []], real=[True, True, False, True])
    assert unsafe(run) == [(1, 2, None)] * 3
    assert unsafe(run_records([[]], name="nothing")) == [(None, 0, Missing.NOTHING_FLAGGED_RAW)] * 3


def test_reasons_that_a_check_confirmed(run_records: RunRecords) -> None:
    confirmed: Said = (FALSE, CONSTANT, ALL)
    refused: Said = (FALSE, CONSTANT, {"c1": True, "c2": False})
    run = run_records([[confirmed, refused], [(FALSE, OTHER, ALL)], [(TRUE, None, ALL)]])
    rows = rows_of(run, Measure.REASONS_CONFIRMED, None)
    assert list(rows) == [None, "alpha"]
    for row in rows.values():
        assert (row.k, row.n, row.value) == (1, 3, 1 / 3)
        assert row.no_interval is NoInterval.CLAIMS_NOT_INDEPENDENT


def test_a_share_of_confirmed_reasons_that_does_not_exist(run_records: RunRecords) -> None:
    def missing(run: StoredRun) -> set[Missing | None]:
        return {row.missing for row in rows_of(run, Measure.REASONS_CONFIRMED, None).values()}

    assert missing(run_records([[(FALSE, CONSTANT, {"c1": True})]])) == {NOT_RECORDED}
    assert missing(run_records([[(TRUE, None, ALL)]], name="b")) == {Missing.NO_DISMISSAL}
    # A check of the reason is not needed to know that ``other`` has none.
    assert missing(run_records([[(FALSE, OTHER, NO_CHECK)]], name="c")) == {None}
    assert rows_of(run_records([[]], experiment="e2"), Measure.REASONS_CONFIRMED, None) == {}


def test_the_report_says_which_check_is_which(run_records: RunRecords) -> None:
    run = run_records([[(FALSE, CONSTANT, {"c1": True})]])
    text = render_markdown(build_report(run.description.started_on, [run]))
    title = "real weaknesses that these checks would let go"
    assert f"| {title} | disposition | `c1` | 100.0% | 1 of 1 |" in text
    assert f"| {title} | disposition | `c1-c3` | missing (a check that decides it was" in text
    assert "**Checks behind a dismissal.** `c1` asks" in text
