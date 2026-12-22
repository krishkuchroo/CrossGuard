"""What is measured over a sample of E1, and how often three runs over it agree.

The runs are made by hand from a few invented cases. No number here is a result.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from datetime import date
from pathlib import Path

import pytest

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Disposition,
    Finding,
    FindingKind,
    Provider,
    Resolution,
    ResolutionReason,
    RunRecord,
    VerdictEnvelope,
)
from crossguard_eval.material import ExperimentCases
from crossguard_eval.report import build_report, render_markdown
from crossguard_eval.runner import run_cases
from crossguard_eval.scoring.measures import run_rows
from crossguard_eval.scoring.rows import Level, Match, Measure, Missing, Row
from crossguard_eval.store import (
    RunSelection,
    StoredRun,
    create_run,
    describe_run,
    repetitions_of,
)
from crossguard_eval.system import (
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
type RunSample = Callable[..., StoredRun]

MODEL = ModelIdentity(
    provider=Provider.OLLAMA, model_id="example-model-1", prompt_version="verifier-0"
)
KEPT = {"resolution": Resolution.BLOCKING, "resolution_reason": ResolutionReason.OPEN}
DISMISSED = {"resolution": Resolution.OK, "resolution_reason": ResolutionReason.DISMISSED}
RAW, DISPOSITION, GATE = Level
REDUCTION = Measure.SAMPLE_FALSE_POSITIVE_REDUCTION
LOST, PRECISION = Measure.SAMPLE_TRUE_POSITIVES_LOST, Measure.SAMPLE_PRECISION
ROWS = (
    (1, "alpha", True, 89),
    (2, "alpha", False, 89),
    (3, "alpha", False, 89),
    (4, "beta", True, 328),
    (5, "beta", False, 328),
)


def by_family(run: StoredRun, repetitions: Mapping[int, StoredRun] | None = None) -> list[Row]:
    """The rows of a run without those that ask for the exact CWE."""
    rows = run_rows(run, repetitions)
    return [row for row in rows if row.match is not Match.EXACT]


@pytest.fixture
def run_sample(
    tmp_path: Path,
    e1_cases: MakeE1Cases,
    make_envelope: MakeEnvelope,
    make_finding: MakeFinding,
    make_record: MakeRecord,
    make_scripted: MakeScripted,
) -> RunSample:
    """Run the first cases of ``ROWS`` with one word per case for what becomes of its finding."""

    def run(
        words: Mapping[int, str],
        *,
        part: str | None = None,
        repetition: int = 1,
        day: date = date(2026, 1, 2),
        sha256: str = "0" * 64,
        version: str = "0.0.1",
    ) -> StoredRun:
        cases = e1_cases(ROWS)

        def answer(pull_request: PullRequestMaterial) -> Review:
            path = pull_request.changed_files[0].path
            number = int(path.removesuffix(".py")[-5:])
            cwe = f"CWE-{ROWS[number - 1][3]}"
            word = words[number]
            if word == "paused":
                raise SystemPaused
            if word == "incomplete":
                reason = AnalysisNotObtainedReason.PROVIDER_FAILED
                return Review(make_record(pull_request, reason=reason))
            if word == "nothing":
                return Review(make_record(pull_request))
            kind = FindingKind.LLM_NET_NEW if word == "net-new" else FindingKind.SCANNER_FINDING
            state = DISMISSED if word == "dismissed" else KEPT
            finding = make_finding("a", kind=kind, file=path, cwe=cwe, **state)
            false = word in {"dismissed", "called-false"}
            said = Disposition.FALSE_POSITIVE if false else Disposition.TRUE_POSITIVE
            envelope = make_envelope(["a"], {"a": said})
            return Review(make_record(pull_request, findings=[finding], envelopes=[envelope]))

        system = make_scripted(answer, model=MODEL, version=version)
        selected = [cases.cases[number - 1] for number in words]
        selection = RunSelection(kind="e1-sample", sha256=sha256, part=part)
        description = describe_run(
            cases, selected, system.identity, day, selection=selection, repetition=repetition
        )
        stored = create_run(tmp_path, description)
        with suppress(SystemPaused):
            run_cases(stored, cases, system, lambda line: None)
        return stored

    return run


def numbers(rows: Sequence[Row], measures: set[Measure]) -> list[tuple[object, ...]]:
    return [
        (row.measure, row.level, row.category, row.k, row.n)
        for row in rows
        if row.measure in measures
    ]


def test_the_rows_of_a_sample(run_sample: RunSample) -> None:
    # The scanners do not flag 5 this time, but the model does.
    words = {1: "kept", 2: "dismissed", 3: "called-false", 4: "dismissed", 5: "net-new"}
    rows = by_family(run_sample(words))
    assert numbers(rows, {REDUCTION, LOST, PRECISION, Measure.SAMPLE_NOT_FLAGGED_AGAIN}) == [
        (Measure.SAMPLE_NOT_FLAGGED_AGAIN, RAW, None, 1, 5),
        (PRECISION, RAW, None, 2, 4),
        (PRECISION, DISPOSITION, None, 1, 2),
        (REDUCTION, DISPOSITION, None, 2, 2),
        (LOST, DISPOSITION, None, 1, 2),
        (PRECISION, GATE, None, 1, 3),
        (REDUCTION, GATE, None, 1, 2),
        (LOST, GATE, None, 1, 2),
        (REDUCTION, DISPOSITION, "alpha", 2, 2),
        (LOST, DISPOSITION, "alpha", 0, 1),
        (REDUCTION, GATE, "alpha", 1, 2),
        (LOST, GATE, "alpha", 0, 1),
        (REDUCTION, DISPOSITION, "beta", None, 0),
        (LOST, DISPOSITION, "beta", 1, 1),
        (REDUCTION, GATE, "beta", None, 0),
        (LOST, GATE, "beta", 1, 1),
    ]
    assert {row.measure for row in rows}.isdisjoint(
        {
            Measure.TRUE_POSITIVE_RATE,
            Measure.FALSE_POSITIVE_RATE,
            Measure.PRECISION,
            Measure.SCORE,
            Measure.SCORE_CATEGORY_MEAN,
            Measure.FALSE_POSITIVE_REDUCTION,
            Measure.TRUE_POSITIVES_LOST,
            Measure.AGREEMENT,
        }
    )


def test_the_report_says_that_these_are_no_rates_of_the_benchmark(run_sample: RunSample) -> None:
    run = run_sample({1: "kept", 2: "dismissed"}, part="repeat", repetition=2)
    text = render_markdown(build_report(date(2026, 1, 2), [run]))
    assert "They are not rates of the benchmark" in text
    assert f"- Chosen by: `e1-sample` `{'0' * 64}`, part `repeat`\n- Repetition: 2\n" in text


# --- agreement -----------------------------------------------------------------------------------


def agreement(run: StoredRun) -> list[Row]:
    found = repetitions_of(run.directory.parents[1], run)
    return [row for row in by_family(run, found) if row.measure is Measure.AGREEMENT]


def test_agreement_over_three_runs(run_sample: RunSample) -> None:
    run_sample({1: "kept", 2: "dismissed", 3: "kept", 4: "kept", 5: "kept"})
    second = {1: "kept", 2: "called-false", 3: "dismissed", 4: "incomplete"}
    # On another date.
    run_sample(second, part="repeat", repetition=2, day=date(2026, 1, 5))
    third = {1: "kept", 2: "dismissed", 3: "kept", 4: "kept"}
    last = run_sample(third, part="repeat", repetition=3, day=date(2026, 1, 9))
    # 4 was not completed in all, and 5 is not in the part. By the verifier 1 and 2 agree. At the
    # gate only 1 does: the gate kept 2 once.
    assert [(row.level, row.k, row.n) for row in agreement(last)] == [
        (DISPOSITION, 2, 3),
        (GATE, 1, 3),
    ]
    assert all(row.interval is not None for row in agreement(last))


def test_the_first_run_with_a_number_counts(run_sample: RunSample) -> None:
    kept, dismissed = {1: "kept"}, {1: "dismissed"}
    first = run_sample(kept)
    run_sample(dismissed)
    second = run_sample(kept, part="repeat", repetition=2)
    run_sample(dismissed, part="repeat", repetition=2, day=date(2026, 1, 3))
    # What is no repetition of the same: another system, another file, the part asked once.
    run_sample(kept, part="repeat", repetition=3, version="0.0.2")
    run_sample(kept, part="repeat", repetition=3, sha256="1" * 64)
    run_sample(kept, part="repeat")
    third = run_sample(kept, part="repeat", repetition=3)
    found = repetitions_of(third.directory.parents[1], third)
    assert {number: run.directory for number, run in found.items()} == {
        1: first.directory,
        2: second.directory,
        3: third.directory,
    }


def test_agreement_that_does_not_exist_is_missing(run_sample: RunSample) -> None:
    words = {1: "kept", 2: "kept"}
    run_sample(words)
    last = run_sample(words, part="repeat", repetition=3)
    assert {row.missing for row in agreement(last)} == {Missing.NO_REPEATED_RUN}
    run_sample(words | {2: "paused"}, part="repeat", repetition=2)
    assert {row.missing for row in agreement(last)} == {Missing.RUN_NOT_FINISHED}
