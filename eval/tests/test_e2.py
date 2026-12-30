"""What is measured in a run of E2.

The runs are made by hand from a few invented cases, and the expected counts were worked out by
hand from the tables below. No number here is a result.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Collection, Sequence
from contextlib import suppress
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    CaseSource,
    Conclusion,
    Disposition,
    Expected,
    ExpectedFinding,
    Finding,
    FindingKind,
    GoldenCase,
    Label,
    LineRange,
    Novelty,
    Provider,
    Resolution,
    ResolutionReason,
    RunRecord,
    Severity,
    Suite,
    VerdictEnvelope,
)
from crossguard_eval.errors import DataError
from crossguard_eval.material import ExperimentCases, PlannedCase
from crossguard_eval.registry import make_system
from crossguard_eval.runner import run_cases
from crossguard_eval.scoring import measures
from crossguard_eval.scoring.cutoffs import read_cutoffs
from crossguard_eval.scoring.e2 import E2Case, e2_case
from crossguard_eval.scoring.measures import check_labels, run_rows
from crossguard_eval.scoring.rows import Level, Match, Measure, Missing, NoInterval, Row, Unit
from crossguard_eval.store import (
    StoredCase,
    StoredRun,
    create_run,
    describe_run,
    repetitions_of,
)
from crossguard_eval.system import (
    ChangedFile,
    ChangeStatus,
    ModelIdentity,
    PullRequestMaterial,
    Review,
    System,
    SystemPaused,
)

type MakeEnvelope = Callable[..., VerdictEnvelope]
type MakeFinding = Callable[..., Finding]
type MakeRecord = Callable[..., RunRecord]
type MakeScripted = Callable[..., System]
type Answer = Callable[[int], tuple[Sequence[Finding], Sequence[VerdictEnvelope]]]
# CWE, file, first and last line.
type Place = tuple[str, str, int, int]
type RunCases = Callable[[Sequence[Sequence[Place]], Answer], StoredRun]

DAY = date(2026, 1, 2)
MODEL = ModelIdentity(
    provider=Provider.OLLAMA, model_id="example-model-1", prompt_version="verifier-0"
)
RAW, DISPOSITION, GATE = Level
IN_FILE, AT_PLACE = Measure.DETECTED_IN_FILE, Measure.DETECTED_AT_PLACE
LOST, CLEAN_FLAGGED = Measure.DETECTIONS_LOST, Measure.CLEAN_FLAGGED
LET_THROUGH = Measure.FINDINGS_LET_THROUGH
OF_E2 = {IN_FILE, AT_PLACE, LOST, CLEAN_FLAGGED, LET_THROUGH}

KEPT = {"resolution": Resolution.BLOCKING, "resolution_reason": ResolutionReason.OPEN}
DISMISSED = {"resolution": Resolution.OK, "resolution_reason": ResolutionReason.DISMISSED}
SUPPRESSED = {"resolution": Resolution.OK, "resolution_reason": ResolutionReason.SUPPRESSED_PATH}
WAIVED = {"resolution": Resolution.OK, "resolution_reason": ResolutionReason.WAIVED}
OLD = {"novelty": Novelty.PRE_EXISTING}
NET_NEW = {"kind": FindingKind.LLM_NET_NEW}
ROUTE = {"kind": FindingKind.ROUTE_AUTH_VIOLATION}
NOT_ANALYSED = {"kind": FindingKind.FILE_NOT_ANALYSED}
TRUE, FALSE = Disposition.TRUE_POSITIVE, Disposition.FALSE_POSITIVE

ONE_PLACE: tuple[Place, ...] = (("CWE-89", "a.py", 10, 12),)
# Two files and two CWEs, as an advisory with two CWE ids and a fix of two files gives them.
FOUR_PLACES: tuple[Place, ...] = (
    ("CWE-89", "a.py", 10, 12),
    ("CWE-89", "b.py", 5, 5),
    ("CWE-22", "a.py", 10, 12),
    ("CWE-22", "b.py", 5, 5),
)
# Each CWE at a place of its own.
TWO_PAIRS: tuple[Place, ...] = (("CWE-89", "a.py", 10, 12), ("CWE-22", "b.py", 50, 50))


@dataclass(frozen=True)
class NoTrees:
    """The systems here look at no file."""

    def write(self, base_dir: Path, head_dir: Path) -> None:
        pass


def by_family(run: StoredRun) -> list[Row]:
    """The rows of a run without those that ask for the exact CWE."""
    return [row for row in run_rows(run) if row.match is not Match.EXACT]


def planned(number: int, places: Sequence[Place], published: date | None = None) -> PlannedCase:
    """A reverted fix with these expected findings, or without any a clean change."""
    case_id = f"case-{number}-{'revert' if places else 'fix'}"
    return PlannedCase(
        case=GoldenCase(
            case_id=case_id,
            suite=Suite.CVE if places else Suite.CLEAN,
            source=CaseSource(
                repo="acme/some-thing",
                base_sha="b" * 40,
                head_sha="c" * 40,
                published_date=published,
            ),
            diff_path=f"diffs/{case_id}.diff",
            expected=Expected(
                findings=[
                    ExpectedFinding(
                        cwe=cwe,
                        file=file,
                        lines=LineRange(start=start, end=end),
                        severity=Severity.HIGH,
                    )
                    for cwe, file, start, end in places
                ]
            ),
            label=Label(labeler="fixture", adjudicated=False),
            tags=["cve:revert", "expected:any-of"] if places else ["cve:fix"],
        ),
        number=number,
        diff=b"",
        changed_files=tuple(
            ChangedFile(path=path, status=ChangeStatus.MODIFIED) for path in ("a.py", "b.py")
        ),
        trees=NoTrees(),
    )


def e2_cases(places: Sequence[Sequence[Place]]) -> ExperimentCases:
    """One case per entry, numbered from 1."""
    cases = tuple(planned(number, each) for number, each in enumerate(places, start=1))
    return ExperimentCases(experiment="e2", suite="cve", benchmark_version="a" * 40, cases=cases)


@pytest.fixture
def run_answers(tmp_path: Path, make_record: MakeRecord, make_scripted: MakeScripted) -> RunCases:
    """Run cases with a system that has a model and a gate and gives the answers of a function."""

    def run(places: Sequence[Sequence[Place]], answer: Answer) -> StoredRun:
        def review(pull_request: PullRequestMaterial) -> Review:
            findings, envelopes = answer(pull_request.number)
            return Review(make_record(pull_request, findings=findings, envelopes=envelopes))

        cases = e2_cases(places)
        system = make_scripted(review, model=MODEL)
        run = create_run(tmp_path, describe_run(cases, cases.cases, system.identity, DAY))
        with suppress(SystemPaused):
            run_cases(run, cases, system, lambda line: None)
        return run

    return run


def measured(run: StoredRun) -> list[Row]:
    """The rows of a run without those that every experiment has, and without the split by date."""
    return [row for row in by_family(run) if row.measure in OF_E2 and row.category is None]


def one(rows: Sequence[Row], measure: Measure, level: Level) -> Row:
    [row] = [row for row in rows if (row.measure, row.level) == (measure, level)]
    return row


SEVEN = (FOUR_PLACES, ONE_PLACE, ONE_PLACE, TWO_PAIRS, (), (), ())
# Which level detects which reverted fix, in the file and at the place, and why:
#
#   case  raw         disposition  gate
#   1     both        both         both    two findings match, each another CWE and file: one case
#   2     file only   no           file    4 lines away; the model calls it a false positive, the
#                                          gate does not agree
#   3     both        no           no      the model calls it a false positive, the gate agrees
#   4     no          both         both    only the model finds it. The scanners have the file of
#                                          one expected finding with the CWE of the other, and a
#                                          pre-existing one at the place, which the gate waives
#
# Which level flags which clean change, and why:
#
#   5     yes         no           yes     a finding without a CWE. The model calls it a false
#                                          positive, the gate lets it through for its path
#   6     yes         no           no      both dismiss it. What is left is a finding of a manifest
#                                          check and one on coverage
#   7     no          yes          yes     a pre-existing one of a scanner, a new one of the model


@pytest.fixture
def seven(make_finding: MakeFinding, make_envelope: MakeEnvelope) -> Answer:
    def answer(number: int) -> tuple[Sequence[Finding], Sequence[VerdictEnvelope]]:
        def finding(name: str, cwe: str | None, file: str, line: int, **parts: Any) -> Finding:
            place = {"file": file, "lines": LineRange(start=line, end=line)}
            return make_finding(name, cwe=cwe, **{**place, **KEPT, **parts})

        match number:
            case 1:
                findings = [finding("a", "CWE-89", "a.py", 11), finding("b", "CWE-22", "b.py", 5)]
                return findings, [make_envelope(["a", "b"], {"a": TRUE, "b": TRUE})]
            case 2:
                # Of the family of the expected one.
                return [finding("a", "CWE-78", "a.py", 16)], [make_envelope(["a"], {"a": FALSE})]
            case 3:
                findings = [finding("a", "CWE-89", "a.py", 15, **DISMISSED)]
                return findings, [make_envelope(["a"], {"a": FALSE})]
            case 4:
                return [
                    finding("a", "CWE-22", "a.py", 11),
                    finding("b", "CWE-89", "a.py", 11, **OLD, **WAIVED),
                    finding("c", "CWE-22", "b.py", 47, **NET_NEW),
                ], [make_envelope(["a"], {"a": TRUE})]
            case 5:
                findings = [finding("a", None, "a.py", 1, **SUPPRESSED)]
                return findings, [make_envelope(["a"], {"a": FALSE})]
            case 6:
                return [
                    finding("a", "CWE-89", "a.py", 1, **DISMISSED),
                    finding("b", None, "a.py", 1, **ROUTE),
                    finding("c", None, "b.py", 1, **NOT_ANALYSED),
                ], [make_envelope(["a"], {"a": FALSE})]
            case _:
                return [
                    finding("a", "CWE-89", "a.py", 1, **OLD),
                    finding("b", "CWE-306", "other.py", 1, **NET_NEW),
                ], [make_envelope(["a"], {"a": TRUE})]

    return answer


def test_a_run_of_four_reverted_and_three_clean_changes(
    run_answers: RunCases, seven: Answer
) -> None:
    rows = measured(run_answers(SEVEN, seven))
    # Measure, level, value, k and n.
    expected: list[tuple[Any, ...]] = [
        (IN_FILE, RAW, 3 / 4, 3, 4),
        (AT_PLACE, RAW, 2 / 4, 2, 4),
        (CLEAN_FLAGGED, RAW, 2 / 3, 2, 3),
        (IN_FILE, DISPOSITION, 2 / 4, 2, 4),
        (AT_PLACE, DISPOSITION, 2 / 4, 2, 4),
        (LOST, DISPOSITION, 2 / 3, 2, 3),
        (CLEAN_FLAGGED, DISPOSITION, 1 / 3, 1, 3),
        (IN_FILE, GATE, 3 / 4, 3, 4),
        (AT_PLACE, GATE, 2 / 4, 2, 4),
        (LOST, GATE, 1 / 3, 1, 3),
        (CLEAN_FLAGGED, GATE, 2 / 3, 2, 3),
        (LET_THROUGH, GATE, 2, None, 7),
    ]
    found = [(row.measure, row.level, row.value, row.k, row.n) for row in rows]
    assert found == expected
    for row in rows:
        counted = row.measure is LET_THROUGH
        assert row.unit is (Unit.FINDINGS if counted else Unit.SHARE)
        assert row.no_interval is (NoInterval.COUNT if counted else None)
        assert (row.interval is None) == counted
        assert row.interval is None or row.interval.method == "wilson"
        assert (row.category, row.missing) == (None, None)


def test_the_exact_cwe_is_asked_for_in_a_second_set_of_rows(
    run_answers: RunCases, seven: Answer
) -> None:
    exact = [row for row in run_rows(run_answers(SEVEN, seven)) if row.match is Match.EXACT]
    over_all = [row for row in exact if row.category is None]
    # The second case is detected by a neighbour of the family only.
    assert [(row.measure, row.level, row.k, row.n) for row in over_all] == [
        (IN_FILE, RAW, 2, 4),
        (AT_PLACE, RAW, 2, 4),
        (IN_FILE, DISPOSITION, 2, 4),
        (AT_PLACE, DISPOSITION, 2, 4),
        (LOST, DISPOSITION, 1, 2),
        (IN_FILE, GATE, 2, 4),
        (AT_PLACE, GATE, 2, 4),
        (LOST, GATE, 1, 2),
    ]


def test_an_unfinished_run_has_the_same_rows_without_a_number(
    run_answers: RunCases, seven: Answer
) -> None:
    def cut_off(number: int) -> tuple[Sequence[Finding], Sequence[VerdictEnvelope]]:
        if number == 6:
            raise SystemPaused
        return seven(number)

    finished, unfinished = (measured(run_answers(SEVEN, answer)) for answer in (seven, cut_off))
    expected = [(row.measure, row.level, row.unit) for row in finished]
    assert [(row.measure, row.level, row.unit) for row in unfinished] == expected
    assert {row.missing for row in unfinished} == {Missing.RUN_NOT_FINISHED}
    assert {(row.value, row.k, row.n, row.interval) for row in unfinished} == {(None,) * 4}


def test_only_completed_cases_are_counted(run_answers: RunCases, seven: Answer) -> None:
    def answer(number: int) -> tuple[Sequence[Finding], Sequence[VerdictEnvelope]]:
        if number in {3, 7}:
            raise RuntimeError("cut off")
        return seven(number)

    rows = measured(run_answers(SEVEN, answer))
    for measure, n in ((IN_FILE, 3), (AT_PLACE, 3), (CLEAN_FLAGGED, 2)):
        assert [one(rows, measure, level).n for level in Level] == [n] * 3
    assert one(rows, LET_THROUGH, GATE).n == 5


@pytest.mark.parametrize(
    ("places", "cwe", "file", "line", "in_file", "at_place"),
    [
        (ONE_PLACE, "CWE-89", "a.py", 7, 1, 1),
        (ONE_PLACE, "CWE-89", "a.py", 6, 1, 0),
        (ONE_PLACE, "CWE-89", "a.py", 15, 1, 1),
        (ONE_PLACE, "CWE-89", "a.py", 16, 1, 0),
        (ONE_PLACE, "CWE-89", "b.py", 11, 0, 0),
        (ONE_PLACE, "CWE-22", "a.py", 11, 0, 0),
        # The file of one expected finding and the CWE of the other: only where both are expected.
        (TWO_PAIRS, "CWE-22", "a.py", 11, 0, 0),
        (FOUR_PLACES, "CWE-22", "a.py", 11, 1, 1),
        # The CWE of one expected finding at the lines of another one of the same file.
        ((ONE_PLACE[0], ("CWE-22", "a.py", 50, 50)), "CWE-22", "a.py", 11, 1, 0),
    ],
)
def test_file_family_and_lines_have_to_be_of_one_expected_finding(
    run_answers: RunCases,
    make_finding: MakeFinding,
    places: Sequence[Place],
    cwe: str,
    file: str,
    line: int,
    in_file: int,
    at_place: int,
) -> None:
    lines = LineRange(start=line, end=line)
    found = make_finding("a", cwe=cwe, file=file, lines=lines, **KEPT)
    rows = measured(run_answers([places], lambda number: ([found], [])))
    for level in Level:
        assert (one(rows, IN_FILE, level).k, one(rows, AT_PLACE, level).k) == (in_file, at_place)


def test_a_set_of_one_kind_has_no_number_for_the_other(
    run_answers: RunCases, make_finding: MakeFinding
) -> None:
    found = make_finding("a", cwe="CWE-89", file="a.py", lines=LineRange(start=11, end=11), **KEPT)
    rows = measured(run_answers([ONE_PLACE], lambda number: ([found], [])))
    for level in Level:
        assert one(rows, IN_FILE, level).value == 1.0
        row = one(rows, CLEAN_FLAGGED, level)
        assert (row.value, row.n, row.missing) == (None, 0, Missing.NO_SUCH_CASE)

    rows = measured(run_answers([()], lambda number: ([found], [])))
    for level in Level:
        assert one(rows, CLEAN_FLAGGED, level).value == 1.0
        for measure in (IN_FILE, AT_PLACE):
            assert one(rows, measure, level).missing is Missing.NO_SUCH_CASE
    for level in (DISPOSITION, GATE):
        assert one(rows, LOST, level).missing is Missing.NOTHING_FLAGGED_RAW


def test_the_silent_control_detects_nothing_and_so_loses_nothing(tmp_path: Path) -> None:
    system = make_system("silent-control")
    cases = e2_cases((ONE_PLACE, ()))
    run = create_run(tmp_path, describe_run(cases, cases.cases, system.identity, DAY))
    run_cases(run, cases, system, lambda line: None)
    rows = measured(run)
    for level in (RAW, GATE):
        for measure in (IN_FILE, AT_PLACE, CLEAN_FLAGGED):
            row = one(rows, measure, level)
            assert (row.value, row.k, row.n) == (0.0, 0, 1)
    row = one(rows, LOST, GATE)
    assert (row.value, row.n, row.missing) == (None, 0, Missing.NOTHING_FLAGGED_RAW)
    of_the_model = [row for row in rows if row.level is DISPOSITION]
    assert {row.missing for row in of_the_model} == {Missing.NO_MODEL_STEP}


# --- labels --------------------------------------------------------------------------------------


def stored(places: Sequence[Place], **parts: Any) -> StoredCase:
    """The case as a run stores it, with other parts of the golden case."""
    cases = e2_cases([places])
    identity = make_system("silent-control").identity
    [case] = describe_run(cases, cases.cases, identity, DAY).cases
    return case.model_copy(update={"case": case.case.model_copy(update=parts)})


def test_a_label_says_what_is_expected() -> None:
    reverted, clean = stored(FOUR_PLACES), stored(())
    findings = tuple(reverted.case.expected.findings)
    assert len(findings) == 4
    assert e2_case(reverted) == E2Case(vulnerable=True, expected=findings)
    assert e2_case(clean) == E2Case(vulnerable=False, expected=())


REVERT, ANY_OF, FIX = "cve:revert", "expected:any-of", "cve:fix"
NO_FINDING = Expected(findings=[])


@pytest.mark.parametrize(
    ("places", "parts"),
    [
        (ONE_PLACE, {"tags": []}),
        (ONE_PLACE, {"tags": [REVERT]}),
        (ONE_PLACE, {"tags": [ANY_OF]}),
        (ONE_PLACE, {"tags": [FIX]}),
        (ONE_PLACE, {"tags": [REVERT, ANY_OF, FIX]}),
        (ONE_PLACE, {"suite": Suite.CLEAN}),
        (ONE_PLACE, {"suite": Suite.SEEDED}),
        (ONE_PLACE, {"expected": NO_FINDING}),
        # The pull request changes no such file.
        ((*ONE_PLACE, ("CWE-89", "c.py", 1, 1)), {}),
        ((), {"tags": []}),
        ((), {"tags": [REVERT, ANY_OF]}),
        ((), {"tags": [FIX, ANY_OF]}),
        ((), {"suite": Suite.CVE}),
        ((), {"suite": Suite.SEEDED}),
    ],
)
def test_a_label_that_contradicts_itself_is_refused(
    places: Sequence[Place], parts: dict[str, Any]
) -> None:
    case = stored(places, **parts)
    with pytest.raises(DataError, match=case.case.case_id):
        e2_case(case)


def test_a_clean_change_with_an_expected_finding_is_refused() -> None:
    case = stored((), expected=stored(ONE_PLACE).case.expected)
    with pytest.raises(DataError, match=case.case.case_id):
        e2_case(case)


def test_every_label_of_a_run_is_checked() -> None:
    cases = e2_cases((ONE_PLACE, ()))
    description = describe_run(cases, cases.cases, make_system("silent-control").identity, DAY)
    check_labels(description)
    first, second = description.cases
    broken = second.model_copy(update={"case": second.case.model_copy(update={"tags": []})})
    with pytest.raises(DataError, match=second.case.case_id):
        check_labels(description.model_copy(update={"cases": (first, broken)}))


# --- detection by date of publication ------------------------------------------------------------


@pytest.fixture
def by_date(
    tmp_path: Path,
    make_record: MakeRecord,
    make_finding: MakeFinding,
    make_scripted: MakeScripted,
    monkeypatch: pytest.MonkeyPatch,
) -> Callable[..., list[Row]]:
    """The split of a run. Only the reverted fixes with an odd number are detected."""

    def split(
        days: Sequence[date | None], cutoff: str | None, model: ModelIdentity | None = MODEL
    ) -> list[Row]:
        entry = {
            "model_id": MODEL.model_id,
            "cutoff": cutoff,
            "source": "https://example.org/models",
            "recorded_on": "2026-01-02",
        }
        known = read_cutoffs(json.dumps([] if cutoff is None else [entry]).encode())
        monkeypatch.setattr(measures, "load_cutoffs", lambda: known)

        def review(pull_request: PullRequestMaterial) -> Review:
            lines = LineRange(start=11, end=11)
            found = make_finding("a", cwe="CWE-89", file="a.py", lines=lines, **KEPT)
            findings = [found] if pull_request.number % 2 else []
            return Review(make_record(pull_request, findings=findings))

        planned_cases = tuple(
            planned(number, ONE_PLACE, day) for number, day in enumerate(days, start=1)
        )
        cases = ExperimentCases("e2", "cve", "a" * 40, planned_cases)
        system = make_scripted(review, model=model)
        run = create_run(tmp_path, describe_run(cases, cases.cases, system.identity, DAY))
        run_cases(run, cases, system, lambda line: None)
        return [row for row in by_family(run) if (row.category or "").startswith("published")]

    return split


def test_the_day_of_the_cutoff_is_not_after_it(by_date: Callable[..., list[Row]]) -> None:
    days = [date(2025, 12, 31), date(2026, 1, 31), date(2026, 2, 1), date(2026, 2, 2)]
    rows = by_date(days, "2026-01")
    expected = [
        (measure, level, category, 1, 2)
        for level in Level
        for category in ("published-after-cutoff", "published-up-to-cutoff")
        for measure in (IN_FILE, AT_PLACE)
    ]
    assert [(r.measure, r.level, r.category, r.k, r.n) for r in rows] == expected


def test_a_group_without_a_case_has_no_number(by_date: Callable[..., list[Row]]) -> None:
    rows = by_date([date(2026, 1, 15)], "2026-01-15")
    found = {(row.category, row.k, row.missing) for row in rows}
    assert found == {
        ("published-after-cutoff", None, Missing.NO_SUCH_CASE),
        ("published-up-to-cutoff", 1, None),
    }


def test_without_a_stated_cutoff_nothing_is_guessed(by_date: Callable[..., list[Row]]) -> None:
    rows = by_date([date(2026, 1, 15)], None)
    assert len(rows) == 12
    assert {row.missing for row in rows} == {Missing.NO_KNOWN_CUTOFF}
    rows = by_date([date(2026, 1, 15)], "2026-01", None)
    assert {(row.level, row.missing) for row in rows} == {
        (RAW, Missing.NO_KNOWN_CUTOFF),
        (DISPOSITION, Missing.NO_MODEL_STEP),
        (GATE, Missing.NO_KNOWN_CUTOFF),
    }


def test_a_case_without_a_date_cannot_be_split(by_date: Callable[..., list[Row]]) -> None:
    with pytest.raises(DataError, match="when its advisory was published"):
        by_date([None], "2026-01")


# --- three repetitions ---------------------------------------------------------------------------


type Repeat = Callable[..., StoredRun]
SPREAD = {
    Measure.REPEATED_DETECTED: DISPOSITION,
    Measure.REPEATED_HELD_BACK: GATE,
    Measure.REPEATED_CLEAN_FLAGGED: DISPOSITION,
    Measure.REPEATED_CLEAN_HELD_BACK: GATE,
}


@pytest.fixture
def repeat(
    tmp_path: Path, make_finding: MakeFinding, make_record: MakeRecord, make_scripted: MakeScripted
) -> Repeat:
    """Three reverted fixes and two clean ones, once. ``found`` has the numbers with a finding.

    Every pull request with a finding is blocked. Of 'incomplete' the analysis is missing.
    """

    def run(
        repetition: int,
        found: Collection[int],
        *,
        incomplete: Collection[int] = (),
        places: Sequence[Place] = ONE_PLACE,
        **identity: Any,
    ) -> StoredRun:
        def review(pull_request: PullRequestMaterial) -> Review:
            lines = LineRange(start=11, end=11)
            number = pull_request.number
            one_finding = make_finding("a", cwe="CWE-89", file="a.py", lines=lines, **KEPT)
            reason = AnalysisNotObtainedReason.NOT_CALLED_FOR
            if number in incomplete:
                reason = AnalysisNotObtainedReason.PROVIDER_FAILED
            return Review(
                make_record(
                    pull_request,
                    findings=[one_finding] if number in found else [],
                    conclusion=Conclusion.FAILURE if number in found else Conclusion.SUCCESS,
                    reason=reason,
                )
            )

        cases = e2_cases([places, ONE_PLACE, ONE_PLACE, (), ()])
        system = make_scripted(review, **{"model": MODEL, **identity})
        description = describe_run(cases, cases.cases, system.identity, DAY, repetition=repetition)
        stored = create_run(tmp_path, description)
        run_cases(stored, cases, system, lambda line: None)
        return stored

    return run


def spread(run: StoredRun) -> dict[tuple[Measure, str | None], Row]:
    rows = run_rows(run, repetitions_of(run.directory.parents[1], run))
    return {
        (row.measure, row.category): row
        for row in rows
        if row.measure in SPREAD and row.match is not Match.EXACT
    }


def left_out(run: StoredRun) -> tuple[int | None, int | None, Missing | None]:
    rows = run_rows(run, repetitions_of(run.directory.parents[1], run))
    [row] = [row for row in rows if row.measure is Measure.REPEATED_LEFT_OUT]
    return row.k, row.n, row.missing


def test_three_runs_say_how_much_is_chance(repeat: Repeat) -> None:
    repeat(1, {1, 2, 4})
    repeat(2, {1, 3})
    last = repeat(3, {1, 2, 3})
    rows = spread(last)
    names = ("in-every-run", "in-any-run", "fewest-in-a-run", "most-in-a-run")
    counts = {
        measure: [(rows[measure, name].k, rows[measure, name].n) for name in names]
        for measure in SPREAD
    }
    noticed, clean = [(1, 3), (3, 3), (2, 3), (3, 3)], [(0, 2), (1, 2), (0, 2), (1, 2)]
    assert counts == {
        Measure.REPEATED_DETECTED: noticed,
        Measure.REPEATED_HELD_BACK: noticed,
        Measure.REPEATED_CLEAN_FLAGGED: clean,
        Measure.REPEATED_CLEAN_HELD_BACK: clean,
    }
    assert {row.level for (measure, _), row in rows.items() if SPREAD[measure] is GATE} == {GATE}
    # The lowest of three is chosen by its result, so an interval for one run would be wrong.
    without = {name for (_, name), row in rows.items() if row.interval is None}
    assert without == {"fewest-in-a-run", "most-in-a-run"}
    assert left_out(last) == (0, 5, None)


def test_only_what_all_three_runs_completed_is_compared(repeat: Repeat) -> None:
    repeat(1, {1, 2})
    repeat(2, {1, 2}, incomplete={2})
    last = repeat(3, {1})
    rows = spread(last)
    row = rows[Measure.REPEATED_DETECTED, "in-any-run"]
    assert (row.k, row.n) == (1, 2)
    # An n of 2 alone would look like a set with two reverted fixes.
    assert left_out(last) == (1, 5, None)


def test_a_spread_needs_three_runs_of_the_same(repeat: Repeat) -> None:
    repeat(1, {1})
    # Another system, and other labels.
    repeat(2, {1}, version="0.0.2")
    repeat(2, {1}, places=TWO_PAIRS)
    last = repeat(3, {1})
    assert {row.missing for row in spread(last).values()} == {Missing.NO_REPEATED_RUN}
    assert left_out(last)[2] is Missing.NO_REPEATED_RUN
    second = repeat(2, {1})
    assert {row.missing for row in spread(last).values()} == {None}
    # The rows stand in the report of the last one alone.
    assert spread(second) == {}


def test_some_cases_of_the_set_are_no_repetition(repeat: Repeat) -> None:
    whole = repeat(1, {1}).description
    assert whole.repetition == 1
    cases = e2_cases([ONE_PLACE, ()])
    with pytest.raises(ValidationError, match="run more than once"):
        describe_run(cases, cases.cases[:1], whole.system, DAY, repetition=2)
