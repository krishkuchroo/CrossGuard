"""What is measured in a run of E1.

The runs are made by hand from a few invented cases, and the expected counts were worked out by
hand from the tables below. No number here is a result.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from contextlib import suppress
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Disposition,
    Finding,
    FindingKind,
    Novelty,
    Provider,
    Resolution,
    ResolutionReason,
    RunRecord,
    VerdictEnvelope,
)
from crossguard_eval.errors import DataError
from crossguard_eval.material import ExperimentCases
from crossguard_eval.registry import make_system
from crossguard_eval.runner import run_cases
from crossguard_eval.scoring.e1 import E1Case, e1_case
from crossguard_eval.scoring.measures import check_labels, run_rows
from crossguard_eval.scoring.rows import (
    OF_A_MATCH,
    Level,
    Match,
    Measure,
    Missing,
    NoInterval,
    Row,
    Unit,
)
from crossguard_eval.store import StoredCase, StoredRun, create_run, describe_run
from crossguard_eval.system import (
    ChangedFile,
    ChangeStatus,
    ModelIdentity,
    PullRequestMaterial,
    Review,
    System,
    SystemPaused,
)

type MakeE1Cases = Callable[[Sequence[tuple[int, str, bool, int]]], ExperimentCases]
type MakeEnvelope = Callable[..., VerdictEnvelope]
type MakeFinding = Callable[..., Finding]
type MakeRecord = Callable[..., RunRecord]
type MakeScripted = Callable[..., System]
type Rows = Sequence[tuple[int, str, bool, int]]
type Answer = Callable[[int, str], tuple[Sequence[Finding], Sequence[VerdictEnvelope]]]
type RunCases = Callable[..., StoredRun]

DAY = date(2026, 1, 2)
MODEL = ModelIdentity(
    provider=Provider.OLLAMA, model_id="example-model-1", prompt_version="verifier-0"
)
RAW, DISPOSITION, GATE = Level
TPR, FPR = Measure.TRUE_POSITIVE_RATE, Measure.FALSE_POSITIVE_RATE
PRECISION, SCORE, MEAN = Measure.PRECISION, Measure.SCORE, Measure.SCORE_CATEGORY_MEAN
REDUCTION, LOST = Measure.FALSE_POSITIVE_REDUCTION, Measure.TRUE_POSITIVES_LOST
UNJUDGED, LET_THROUGH = Measure.UNJUDGED_FINDINGS, Measure.FINDINGS_LET_THROUGH
OF_E1 = {TPR, FPR, PRECISION, SCORE, MEAN, REDUCTION, LOST, UNJUDGED, LET_THROUGH}

KEPT = {"resolution": Resolution.BLOCKING, "resolution_reason": ResolutionReason.OPEN}
DISMISSED = {"resolution": Resolution.OK, "resolution_reason": ResolutionReason.DISMISSED}
SUPPRESSED = {"resolution": Resolution.OK, "resolution_reason": ResolutionReason.SUPPRESSED_PATH}
OLD = {"novelty": Novelty.PRE_EXISTING}
NET_NEW = {"kind": FindingKind.LLM_NET_NEW}
ROUTE = {"kind": FindingKind.ROUTE_AUTH_VIOLATION}
TRUE, FALSE = Disposition.TRUE_POSITIVE, Disposition.FALSE_POSITIVE

# One real case and one trap in one category.
PAIR: Rows = ((1, "alpha", True, 89), (2, "alpha", False, 89))


def by_family(run: StoredRun) -> list[Row]:
    """The rows of a run without those that ask for the exact CWE."""
    return [row for row in run_rows(run) if row.match is not Match.EXACT]


@pytest.fixture
def run_answers(
    tmp_path: Path, e1_cases: MakeE1Cases, make_record: MakeRecord, make_scripted: MakeScripted
) -> RunCases:
    """Run cases with a system that has a model and a gate and gives the answers of a function.

    The function gets the number of the test and the path of its file.
    """

    def run(rows: Rows, answer: Answer) -> StoredRun:
        def review(pull_request: PullRequestMaterial) -> Review:
            path = pull_request.changed_files[0].path
            number = int(path.removesuffix(".py")[-5:])
            findings, envelopes = answer(number, path)
            return Review(make_record(pull_request, findings=findings, envelopes=envelopes))

        cases = e1_cases(rows)
        system = make_scripted(review, model=MODEL)
        run = create_run(tmp_path, describe_run(cases, cases.cases, system.identity, DAY))
        with suppress(SystemPaused):
            run_cases(run, cases, system, lambda line: None)
        return run

    return run


def measured(run: StoredRun) -> list[Row]:
    """The rows of a run without those that every experiment has."""
    return [row for row in by_family(run) if row.measure in OF_E1]


def one(rows: Sequence[Row], measure: Measure, level: Level, category: str | None = None) -> Row:
    [row] = [
        row for row in rows if (row.measure, row.level, row.category) == (measure, level, category)
    ]
    return row


def counts(row: Row) -> tuple[int | None, ...]:
    if row.against_n is None:
        return row.k, row.n
    return row.k, row.n, row.against_k, row.against_n


EIGHT: Rows = (
    (1, "alpha", True, 89),
    (2, "alpha", True, 89),
    (3, "alpha", True, 89),
    (4, "alpha", False, 89),
    (5, "alpha", False, 89),
    (6, "beta", True, 328),
    (7, "beta", False, 328),
    (8, "beta", False, 328),
)
# Which level flags which case, and why:
#
#   case           raw  disposition  gate
#   1 alpha real   yes  yes          yes   two scanners report it; it counts once
#   2 alpha real   yes  no           no    the model calls it a false positive, the gate agrees
#   3 alpha real   no   no           no    a pre-existing finding only
#   4 alpha trap   yes  no           no    the model calls it a false positive, the gate agrees
#   5 alpha trap   yes  no           yes   the model calls it a false positive, the gate does not
#   6 beta  real   yes  no           yes   the same, and the scanner names another CWE of the family
#   7 beta  trap   no   no           no    only the model reports something, of another family
#   8 beta  trap   no   no           no    three findings that do not match
#
# New findings that do not match: 7 has one of the model; 8 has one of a scanner of another family,
# which the model calls a false positive and the gate keeps, one of a scanner without a CWE, which
# the gate lets through for its path, and one of the model in another file. That is 2 raw, 3 at
# the disposition level and 4 at the gate. In 3 there is a pre-existing one of another family and a
# finding of a manifest check, and neither counts.


@pytest.fixture
def eight(make_finding: MakeFinding, make_envelope: MakeEnvelope) -> Answer:
    def answer(number: int, path: str) -> tuple[Sequence[Finding], Sequence[VerdictEnvelope]]:
        def finding(name: str, cwe: str | None = "CWE-89", **parts: Any) -> Finding:
            return make_finding(name, **{"file": path, "cwe": cwe, **KEPT, **parts})

        match number:
            case 1:
                findings = [finding("a"), finding("b", "CWE-78", tool="bandit")]
                return findings, [make_envelope(["a", "b"], {"a": TRUE, "b": TRUE})]
            case 2 | 4:
                return [finding("a", **DISMISSED)], [make_envelope(["a"], {"a": FALSE})]
            case 3:
                return [
                    finding("a", **OLD),
                    finding("b", "CWE-22", **OLD),
                    finding("c", None, **ROUTE),
                ], []
            case 5:
                return [finding("a")], [make_envelope(["a"], {"a": FALSE})]
            case 6:
                return [finding("a", "CWE-327")], [make_envelope(["a"], {"a": FALSE})]
            case 7:
                return [finding("a", "CWE-22", **NET_NEW)], [make_envelope([], {})]
            case _:
                return [
                    finding("a", "CWE-22"),
                    finding("b", None, **SUPPRESSED),
                    finding("c", "CWE-328", file="app.py", **NET_NEW),
                ], [make_envelope(["a", "b"], {"a": FALSE, "b": TRUE})]

    return answer


def test_a_run_of_two_categories(run_answers: RunCases, eight: Answer) -> None:
    rows = measured(run_answers(EIGHT, eight))
    # Measure, level, category, value, then k of n, and for a score the k of n it is taken from.
    expected: list[tuple[Any, ...]] = [
        (TPR, RAW, None, 3 / 4, 3, 4),
        (FPR, RAW, None, 2 / 4, 2, 4),
        (PRECISION, RAW, None, 3 / 5, 3, 5),
        (SCORE, RAW, None, 3 / 4 - 2 / 4, 3, 4, 2, 4),
        # Of 2/3 - 2/2 and 1/1 - 0/2.
        (MEAN, RAW, None, 1 / 3, None, 2),
        (UNJUDGED, RAW, None, 2, None, 8),
        (TPR, DISPOSITION, None, 1 / 4, 1, 4),
        (FPR, DISPOSITION, None, 0.0, 0, 4),
        (PRECISION, DISPOSITION, None, 1.0, 1, 1),
        (SCORE, DISPOSITION, None, 1 / 4, 1, 4, 0, 4),
        # Of 1/3 - 0/2 and 0/1 - 0/2.
        (MEAN, DISPOSITION, None, 1 / 6, None, 2),
        (REDUCTION, DISPOSITION, None, 1.0, 2, 2),
        (LOST, DISPOSITION, None, 2 / 3, 2, 3),
        (UNJUDGED, DISPOSITION, None, 3, None, 8),
        (TPR, GATE, None, 2 / 4, 2, 4),
        (FPR, GATE, None, 1 / 4, 1, 4),
        (PRECISION, GATE, None, 2 / 3, 2, 3),
        (SCORE, GATE, None, 2 / 4 - 1 / 4, 2, 4, 1, 4),
        # Of 1/3 - 1/2 and 1/1 - 0/2.
        (MEAN, GATE, None, 5 / 12, None, 2),
        (REDUCTION, GATE, None, 1 / 2, 1, 2),
        (LOST, GATE, None, 1 / 3, 1, 3),
        (UNJUDGED, GATE, None, 4, None, 8),
        (LET_THROUGH, GATE, None, 1, None, 8),
        (TPR, RAW, "alpha", 2 / 3, 2, 3),
        (FPR, RAW, "alpha", 1.0, 2, 2),
        (SCORE, RAW, "alpha", 2 / 3 - 1, 2, 3, 2, 2),
        (TPR, DISPOSITION, "alpha", 1 / 3, 1, 3),
        (FPR, DISPOSITION, "alpha", 0.0, 0, 2),
        (SCORE, DISPOSITION, "alpha", 1 / 3, 1, 3, 0, 2),
        (TPR, GATE, "alpha", 1 / 3, 1, 3),
        (FPR, GATE, "alpha", 1 / 2, 1, 2),
        (SCORE, GATE, "alpha", 1 / 3 - 1 / 2, 1, 3, 1, 2),
        (TPR, RAW, "beta", 1.0, 1, 1),
        (FPR, RAW, "beta", 0.0, 0, 2),
        (SCORE, RAW, "beta", 1.0, 1, 1, 0, 2),
        (TPR, DISPOSITION, "beta", 0.0, 0, 1),
        (FPR, DISPOSITION, "beta", 0.0, 0, 2),
        (SCORE, DISPOSITION, "beta", 0.0, 0, 1, 0, 2),
        (TPR, GATE, "beta", 1.0, 1, 1),
        (FPR, GATE, "beta", 0.0, 0, 2),
        (SCORE, GATE, "beta", 1.0, 1, 1, 0, 2),
    ]
    found = [(row.measure, row.level, row.category, row.value, *counts(row)) for row in rows]
    assert found == [(*each[:3], pytest.approx(each[3]), *each[4:]) for each in expected]

    methods = {SCORE: "newcombe", TPR: "wilson", FPR: "wilson", PRECISION: "wilson"}
    methods |= {REDUCTION: "wilson", LOST: "wilson"}
    reasons = {MEAN: NoInterval.MEAN_OF_CATEGORIES, UNJUDGED: NoInterval.COUNT}
    reasons |= {LET_THROUGH: NoInterval.COUNT}
    for row in rows:
        method = None if row.interval is None else row.interval.method
        assert (method, row.no_interval) == (methods.get(row.measure), reasons.get(row.measure))
        assert row.missing is None
    units = {SCORE: Unit.DIFFERENCE, MEAN: Unit.DIFFERENCE}
    units |= {UNJUDGED: Unit.FINDINGS, LET_THROUGH: Unit.FINDINGS}
    assert all(row.unit is units.get(row.measure, Unit.SHARE) for row in rows)


def test_an_unfinished_run_has_the_same_rows_without_a_number(
    run_answers: RunCases, eight: Answer
) -> None:
    def cut_off(number: int, path: str) -> tuple[Sequence[Finding], Sequence[VerdictEnvelope]]:
        # The other category has no answer at all.
        if number == 5:
            raise SystemPaused
        return eight(number, path)

    def places(rows: Sequence[Row]) -> list[tuple[Measure, Level | None, str | None, Unit]]:
        return [(row.measure, row.level, row.category, row.unit) for row in rows]

    finished, unfinished = (measured(run_answers(EIGHT, answer)) for answer in (eight, cut_off))
    assert places(unfinished) == places(finished)
    assert {row.missing for row in unfinished} == {Missing.RUN_NOT_FINISHED}
    # Nor does it say how many are flagged so far, which would be the n of the precision.
    assert {(row.value, row.k, row.n, row.interval) for row in unfinished} == {(None,) * 4}


def test_only_completed_cases_are_counted(
    e1_cases: MakeE1Cases,
    make_record: MakeRecord,
    make_scripted: MakeScripted,
    make_finding: MakeFinding,
    make_envelope: MakeEnvelope,
    tmp_path: Path,
) -> None:
    def review(pull_request: PullRequestMaterial) -> Review:
        path = pull_request.changed_files[0].path
        findings = [make_finding("a", file=path, **KEPT), make_finding("b", file="x", **KEPT)]
        if path.endswith("3.py"):
            raise RuntimeError("cut off")
        if path.endswith("4.py"):
            reason = AnalysisNotObtainedReason.PROVIDER_FAILED
            return Review(make_record(pull_request, findings=findings, reason=reason))
        call = make_envelope(["a"], {"a": TRUE})
        return Review(make_record(pull_request, findings=findings, envelopes=[call]))

    cases = e1_cases((*PAIR, (3, "alpha", True, 89), (4, "alpha", False, 89)))
    system = make_scripted(review, model=MODEL)
    run = create_run(tmp_path, describe_run(cases, cases.cases, system.identity, DAY))
    run_cases(run, cases, system, lambda line: None)
    rows = measured(run)
    for level in Level:
        for category in (None, "alpha"):
            assert counts(one(rows, TPR, level, category)) == (1, 1)
            assert counts(one(rows, FPR, level, category)) == (1, 1)
        assert (one(rows, UNJUDGED, level).value, one(rows, UNJUDGED, level).n) == (2, 2)


def test_the_two_corners(run_answers: RunCases, make_finding: MakeFinding) -> None:
    def everything(number: int, path: str) -> tuple[Sequence[Finding], Sequence[VerdictEnvelope]]:
        return [make_finding("a", file=path, **KEPT)], []

    def nothing(number: int, path: str) -> tuple[Sequence[Finding], Sequence[VerdictEnvelope]]:
        return [], []

    for answer, rate in ((everything, 1.0), (nothing, 0.0)):
        rows = measured(run_answers(PAIR, answer))
        for level in Level:
            found = [one(rows, measure, level).value for measure in (TPR, FPR, SCORE, MEAN)]
            assert found == [rate, rate, 0.0, 0.0]


def test_a_category_of_one_kind_is_not_in_the_mean(
    run_answers: RunCases, make_finding: MakeFinding
) -> None:
    def answer(number: int, path: str) -> tuple[Sequence[Finding], Sequence[VerdictEnvelope]]:
        # The real case of the first category and the trap of the second.
        return ([make_finding("a", file=path, **KEPT)], []) if number in {1, 3} else ([], [])

    rows = measured(run_answers((*PAIR, (3, "beta", False, 89)), answer))
    mean = one(rows, MEAN, RAW)
    assert (mean.value, mean.k, mean.n) == (1.0, None, 1)
    assert mean.no_interval is NoInterval.MEAN_OF_CATEGORIES
    assert counts(one(rows, SCORE, RAW)) == (1, 1, 1, 2)
    assert counts(one(rows, FPR, RAW, "beta")) == (1, 1)
    for measure in (TPR, SCORE):
        assert one(rows, measure, RAW, "beta").missing is Missing.NO_SUCH_CASE

    rows = measured(run_answers(((1, "alpha", True, 89), (3, "beta", False, 89)), answer))
    mean = one(rows, MEAN, RAW)
    assert (mean.value, mean.missing) == (None, Missing.NO_SUCH_CATEGORY)
    # Over all cases there are both kinds.
    assert one(rows, SCORE, RAW).value == 0.0


@pytest.mark.parametrize(
    ("raw", "net_new", "expected"),
    [
        # The numbers of the traps that a scanner reports, and of those that only the model does.
        ({1, 2}, set[int](), (0.0, 0, 2, None)),
        ({1, 2}, {3}, (-1 / 2, -1, 2, NoInterval.NOT_A_SHARE_OF_RAW)),
        ({1}, {2, 3}, (-2.0, -2, 1, NoInterval.NOT_A_SHARE_OF_RAW)),
    ],
)
def test_a_trap_that_only_the_model_flags_is_no_share_of_the_raw_ones(
    run_answers: RunCases,
    make_finding: MakeFinding,
    raw: set[int],
    net_new: set[int],
    expected: tuple[float, int, int, NoInterval | None],
) -> None:
    def answer(number: int, path: str) -> tuple[Sequence[Finding], Sequence[VerdictEnvelope]]:
        parts = NET_NEW if number in net_new else {}
        flagged = number in raw | net_new
        return ([make_finding("a", file=path, **KEPT, **parts)] if flagged else []), []

    traps: Rows = tuple((number, "alpha", False, 89) for number in (1, 2, 3))
    rows = measured(run_answers(traps, answer))
    for level in (DISPOSITION, GATE):
        row = one(rows, REDUCTION, level)
        assert (row.value, row.k, row.n, row.no_interval) == expected
        assert (row.interval is None) == (row.no_interval is not None)


def test_as_many_flagged_as_raw_can_still_be_other_ones(
    run_answers: RunCases, make_finding: MakeFinding, make_envelope: MakeEnvelope
) -> None:
    def answer(number: int, path: str) -> tuple[Sequence[Finding], Sequence[VerdictEnvelope]]:
        if number == 1:
            dismissed = make_finding("a", file=path, **DISMISSED)
            return [dismissed], [make_envelope(["a"], {"a": FALSE})]
        return [make_finding("a", file=path, **KEPT, **NET_NEW)], [make_envelope([], {})]

    rows = measured(run_answers(((1, "alpha", False, 89), (2, "alpha", False, 89)), answer))
    for level in (DISPOSITION, GATE):
        row = one(rows, REDUCTION, level)
        assert (row.value, row.k, row.n) == (0.0, 0, 1)
        assert row.no_interval is NoInterval.NOT_A_SHARE_OF_RAW


def test_without_a_raw_one_nothing_is_removed_or_lost(
    run_answers: RunCases, make_finding: MakeFinding
) -> None:
    def answer(number: int, path: str) -> tuple[Sequence[Finding], Sequence[VerdictEnvelope]]:
        return [make_finding("a", file=path, **KEPT, **NET_NEW)], []

    rows = measured(run_answers(PAIR, answer))
    for level in (DISPOSITION, GATE):
        assert counts(one(rows, TPR, level)) == (1, 1)
        for measure in (REDUCTION, LOST):
            row = one(rows, measure, level)
            assert (row.value, row.missing) == (None, Missing.NOTHING_FLAGGED_RAW)
    assert one(rows, PRECISION, RAW).missing is Missing.NOTHING_FLAGGED


def test_the_silent_control_has_rates_and_no_precision(
    e1_cases: MakeE1Cases, tmp_path: Path
) -> None:
    system = make_system("silent-control")
    cases = e1_cases(PAIR)
    run = create_run(tmp_path, describe_run(cases, cases.cases, system.identity, DAY))
    run_cases(run, cases, system, lambda line: None)
    rows = measured(run)
    for level in (RAW, GATE):
        for measure in (TPR, FPR, SCORE):
            for category in (None, "alpha"):
                row = one(rows, measure, level, category)
                assert (row.value, row.k, row.n) == (0.0, 0, 1)
                assert row.interval is not None
        assert one(rows, PRECISION, level).missing is Missing.NOTHING_FLAGGED
        assert one(rows, UNJUDGED, level).value == 0
    for measure in (REDUCTION, LOST):
        assert one(rows, measure, GATE).missing is Missing.NOTHING_FLAGGED_RAW
    assert one(rows, LET_THROUGH, GATE).value == 0
    of_the_model = [row for row in rows if row.level is DISPOSITION]
    assert {row.missing for row in of_the_model} == {Missing.NO_MODEL_STEP}


@pytest.fixture
def pair(e1_cases: MakeE1Cases, make_scripted: MakeScripted) -> tuple[StoredCase, StoredCase]:
    """A real case and a trap, as a run stores them."""
    cases = e1_cases(PAIR)
    system = make_system("silent-control")
    real, trap = describe_run(cases, cases.cases, system.identity, DAY).cases
    return real, trap


def test_a_label_says_what_is_expected(pair: tuple[StoredCase, StoredCase]) -> None:
    real, trap = pair
    path = "testcode/BenchmarkTest0000{}.py"
    assert e1_case(real) == E1Case("alpha", "CWE-89", real=True, file=path.format(1))
    assert e1_case(trap) == E1Case("alpha", "CWE-89", real=False, file=path.format(2))


def changed(
    stored: StoredCase,
    *,
    tags: Sequence[str] | None = None,
    files: Sequence[tuple[str, ChangeStatus]] | None = None,
    **finding: Any,
) -> StoredCase:
    """The case with other tags or files, or with other parts of its expected finding."""
    case = stored.case.model_copy(deep=True)
    case.tags = list(case.tags if tags is None else tags)
    for expected in case.expected.findings:
        for name, value in finding.items():
            setattr(expected, name, value)
    changed_files = stored.changed_files
    if files is not None:
        changed_files = tuple(ChangedFile(path=path, status=status) for path, status in files)
    return stored.model_copy(update={"case": case, "changed_files": changed_files})


def refused(stored: StoredCase) -> None:
    with pytest.raises(DataError, match=stored.case.case_id):
        e1_case(stored)


@pytest.mark.parametrize("name", ["cwe", "category", "real"])
def test_a_label_without_one_valid_tag_of_each_is_refused(
    pair: tuple[StoredCase, StoredCase], name: str
) -> None:
    prefix = f"owasp:{name}:"
    other = {"cwe": "CWE-22", "category": "beta", "real": "false"}[name]
    for stored in pair:
        others = [tag for tag in stored.case.tags if not tag.startswith(prefix)]
        assert len(others) == len(stored.case.tags) - 1
        refused(changed(stored, tags=others))
        refused(changed(stored, tags=[*stored.case.tags, f"{prefix}{other}"]))
        # A row could not hold the first two, and the others would never match.
        for value in ("a|b", "a" * 41, "", "CWE-", "CWE-\u0667\u0669", "True"):
            if name != "category" or value in {"a|b", "a" * 41, ""}:
                refused(changed(stored, tags=[*others, f"{prefix}{value}"]))


def test_a_label_that_contradicts_the_expected_finding_is_refused(
    pair: tuple[StoredCase, StoredCase],
) -> None:
    real, trap = pair
    [finding] = real.case.expected.findings

    def with_findings(stored: StoredCase, number: int) -> StoredCase:
        expected = stored.case.expected.model_copy(update={"findings": [finding] * number})
        case = stored.case.model_copy(update={"expected": expected})
        return stored.model_copy(update={"case": case})

    refused(with_findings(real, 0))
    refused(with_findings(real, 2))
    refused(with_findings(trap, 1))
    refused(changed(real, cwe="CWE-78"))
    refused(changed(real, file="testcode/BenchmarkTest00002.py"))


def test_a_label_needs_one_added_file(pair: tuple[StoredCase, StoredCase]) -> None:
    for stored in pair:
        [added] = stored.changed_files
        refused(changed(stored, files=[]))
        refused(changed(stored, files=[(added.path, ChangeStatus.MODIFIED)]))
        both = [(added.path, ChangeStatus.ADDED), ("app.py", ChangeStatus.MODIFIED)]
        refused(changed(stored, files=both))


def test_every_label_of_a_run_is_checked(
    e1_cases: MakeE1Cases, pair: tuple[StoredCase, StoredCase]
) -> None:
    cases = e1_cases(PAIR)
    description = describe_run(cases, cases.cases, make_system("silent-control").identity, DAY)
    check_labels(description)
    broken = (pair[0], changed(pair[1], tags=[]))
    with pytest.raises(DataError, match=pair[1].case.case_id):
        check_labels(description.model_copy(update={"cases": broken}))


def test_the_same_numbers_with_the_exact_cwe(
    run_answers: RunCases, make_finding: MakeFinding
) -> None:
    def answer(number: int, path: str) -> tuple[Sequence[Finding], Sequence[VerdictEnvelope]]:
        # On the real case a neighbour of the family, on the trap the very CWE.
        return [make_finding("a", file=path, cwe="CWE-78" if number == 1 else "CWE-89", **KEPT)], []

    rows = run_rows(run_answers(PAIR, answer))
    by_family = [row for row in rows if row.match is Match.FAMILY]
    exact = [row for row in rows if row.match is Match.EXACT]
    places = [
        [(row.measure, row.level, row.category) for row in each] for each in (by_family, exact)
    ]
    assert places[0] == places[1]
    assert {row.measure for row in rows if row.match is None}.isdisjoint(OF_A_MATCH)
    assert [counts(one(each, TPR, RAW)) for each in (by_family, exact)] == [(1, 1), (0, 1)]
    assert [counts(one(each, FPR, RAW)) for each in (by_family, exact)] == [(1, 1), (1, 1)]
    # What is no match is not judged.
    assert [one(each, UNJUDGED, RAW).value for each in (by_family, exact)] == [0, 1]
