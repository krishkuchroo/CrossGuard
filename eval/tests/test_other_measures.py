"""The numbers beside detection: analysis, dropped claims, time and cost.

The runs are made by hand from at most ten invented cases. No number here is a result.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Disposition,
    Finding,
    FindingKind,
    LineRange,
    MaterialRef,
    Provider,
    ReasonCode,
    Resolution,
    ResolutionReason,
    RunRecord,
    VerdictEnvelope,
)
from crossguard_eval.cli import main
from crossguard_eval.fetching import EvalContext
from crossguard_eval.report import MEASURE_TITLES, Report, build_report, render_markdown
from crossguard_eval.scoring.measures import run_rows
from crossguard_eval.scoring.rows import Level, Measure, Missing, NoInterval, Row, Unit
from crossguard_eval.store import StoredRun
from crossguard_eval.system import (
    ModelIdentity,
    PullRequestMaterial,
    Review,
    StageUsage,
    System,
    SystemPaused,
)
from crossguard_testkit import examples

type Answer = Callable[[int, PullRequestMaterial], Review]
type MakeEnvelope = Callable[..., VerdictEnvelope]
type MakeFinding = Callable[..., Finding]
type MakeRecord = Callable[..., RunRecord]
type MakeScripted = Callable[..., System]
type RunScript = Callable[..., StoredRun]

MODEL = ModelIdentity(
    provider=Provider.OLLAMA, model_id="example-model-1", prompt_version="verifier-0"
)
OF_THE_MODEL = [
    Measure.ANALYSIS_OBTAINED,
    Measure.ANALYSIS_NOT_CALLED_FOR,
    Measure.NET_NEW_FINDINGS,
    Measure.UNGROUNDED_CLAIMS,
]
OF_A_STAGE = [
    Measure.MODEL_CALLS,
    Measure.INPUT_TOKENS,
    Measure.OUTPUT_TOKENS,
    Measure.API_EQUIVALENT_USD,
    Measure.STAGE_SECONDS,
]
UNANALYSED, AGAIN = Measure.CASES_WITH_UNANALYSED_FILE, Measure.CASES_STARTED_AGAIN
DROPPED = Measure.UNGROUNDED_CLAIMS
OTHERS = [
    *OF_THE_MODEL,
    UNANALYSED,
    AGAIN,
    Measure.SECONDS_MEDIAN,
    Measure.SECONDS_LONGEST,
    *OF_A_STAGE,
]
KEPT = {"resolution": Resolution.BLOCKING, "resolution_reason": ResolutionReason.OPEN}
TRUE, FALSE = Disposition.TRUE_POSITIVE, Disposition.FALSE_POSITIVE
PERSON = Disposition.NEEDS_HUMAN


def others(run: StoredRun) -> list[Row]:
    return [row for row in run_rows(run) if row.measure in OTHERS]


def one(run: StoredRun, measure: Measure, stage: str | None = None) -> Row:
    [row] = [row for row in run_rows(run) if (row.measure, row.stage) == (measure, stage)]
    return row


@pytest.fixture
def plain(make_record: MakeRecord) -> Answer:
    """Finds nothing and says nothing else."""
    return lambda number, given: Review(make_record(given))


def test_analysis_obtained_and_not_called_for(
    run_script: RunScript, make_record: MakeRecord, make_envelope: MakeEnvelope
) -> None:
    def answer(number: int, given: PullRequestMaterial) -> Review:
        if number == 4:
            reason = AnalysisNotObtainedReason.PROVIDER_FAILED
            return Review(make_record(given, reason=reason))
        return Review(make_record(given, envelopes=[make_envelope([], {})] if number < 3 else []))

    run = run_script("e2", [True, True, False, False], answer, model=MODEL)
    rows = others(run)
    assert [row.measure for row in rows] == OTHERS
    # The fourth case is incomplete.
    obtained, not_called_for = rows[:2]
    assert (obtained.k, obtained.n, obtained.level) == (2, 3, Level.DISPOSITION)
    assert (not_called_for.k, not_called_for.n) == (1, 3)
    assert obtained.interval is not None and not_called_for.interval is not None


def test_without_a_model_nothing_is_said_about_one(run_script: RunScript, plain: Answer) -> None:
    run = run_script("e1", [True, False], plain)
    for measure in OF_THE_MODEL:
        assert one(run, measure).missing is Missing.NO_MODEL_STEP
    assert (one(run, UNANALYSED).k, one(run, UNANALYSED).n) == (0, 2)


def test_more_findings_of_the_model_than_cases(
    e1_context: EvalContext,
    make_record: MakeRecord,
    make_finding: MakeFinding,
    make_scripted: MakeScripted,
    tmp_path: Path,
) -> None:
    def answer(given: PullRequestMaterial) -> Review:
        number = 3 if given.changed_files[0].path.endswith("1.py") else 2
        found = [
            make_finding(f"finding-{each}", kind=FindingKind.LLM_NET_NEW, **KEPT)
            for each in range(number)
        ]
        return Review(
            make_record(given, findings=[*found, make_finding("other", file="b.py", **KEPT)])
        )

    results = tmp_path / "results"
    directories = ["--cache-dir", str(e1_context.layout.root), "--results-dir", str(results)]
    status = main(
        ["run", "e1", "--system", "scripted", *directories],
        git=e1_context.git,
        pins_dir=e1_context.pins_dir,
        systems={"scripted": lambda: make_scripted(answer, model=MODEL)},
    )
    assert status == 0
    [directory] = [path for path in results.iterdir() if path.is_dir()]
    [run] = Report.model_validate_json((directory / "report.json").read_bytes()).runs
    [row] = [row for row in run.rows if row.measure is Measure.NET_NEW_FINDINGS]
    assert (row.value, row.k, row.n, row.unit) == (5, None, 2, Unit.FINDINGS)
    assert row.no_interval is NoInterval.COUNT
    title = MEASURE_TITLES[Measure.NET_NEW_FINDINGS]
    text = (directory / "report.md").read_text("utf-8")
    assert f"| {title} | disposition | - | 5 | n = 2 | none (a count) |" in text


def test_the_share_of_dropped_claims(
    run_script: RunScript, make_record: MakeRecord, make_envelope: MakeEnvelope
) -> None:
    def answer(number: int, given: PullRequestMaterial) -> Review:
        first = make_envelope(["a", "b", "c"], {"a": TRUE, "b": FALSE, "c": PERSON})
        if number == 1:
            # Two verdicts that claim something, then one more of a second call and a finding.
            second = make_envelope(["a"], {"a": FALSE})
            second.verdict.net_new_findings = examples.verdict().net_new_findings
            return Review(make_record(given, envelopes=[first, second], ungrounded=3))
        return Review(make_record(given, envelopes=[first] if number == 2 else []))

    row = one(run_script("e1", [True, False, False], answer, model=MODEL), DROPPED)
    assert (row.value, row.k, row.n) == (3 / 6, 3, 6)
    assert (row.interval, row.no_interval) == (None, NoInterval.CLAIMS_NOT_INDEPENDENT)


def test_a_call_that_asks_again_makes_no_new_claim(
    run_script: RunScript, make_record: MakeRecord, make_envelope: MakeEnvelope
) -> None:
    def of(file: str, given: Sequence[str], **said: Disposition) -> VerdictEnvelope:
        whole = MaterialRef(file=file, lines=[LineRange(start=1, end=2)])
        call = make_envelope(given, said)
        call.verdict.net_new_findings = examples.verdict().net_new_findings
        return call.model_copy(update={"given_material": [whole]})

    def answer(number: int, given: PullRequestMaterial) -> Review:
        first = of("a.py", ["a", "b"], a=TRUE, b=TRUE)
        # Two calls about no finding are two calls: only an answer about one is asked for again.
        others = [of("b.py", []), of("b.py", [])]
        again = of("a.py", ["b", "a"], a=TRUE, b=FALSE)
        return Review(make_record(given, envelopes=[first, *others, again], ungrounded=1))

    row = one(run_script("e1", [True], answer, model=MODEL), DROPPED)
    assert (row.k, row.n) == (1, 5)


def test_one_record_with_more_dropped_claims_than_claims_is_enough(
    run_script: RunScript, make_record: MakeRecord, make_envelope: MakeEnvelope
) -> None:
    names = ["a", "b", "c", "d", "e"]

    def answer(number: int, given: PullRequestMaterial) -> Review:
        if number == 2:
            return Review(make_record(given, envelopes=[make_envelope([], {})], ungrounded=2))
        call = make_envelope(names, dict.fromkeys(names, TRUE))
        return Review(make_record(given, envelopes=[call]))

    row = one(run_script("e1", [True, True, False, False], answer, model=MODEL), DROPPED)
    assert (row.value, row.missing) == (None, Missing.CLAIMS_DO_NOT_ADD_UP)


def test_no_claim_is_not_a_share_of_0(
    run_script: RunScript, make_record: MakeRecord, make_envelope: MakeEnvelope
) -> None:
    def answer(number: int, given: PullRequestMaterial) -> Review:
        return Review(make_record(given, envelopes=[make_envelope(["a"], {"a": PERSON})]))

    row = one(run_script("e1", [True, False], answer, model=MODEL), DROPPED)
    assert (row.value, row.n, row.missing) == (None, 0, Missing.NO_CLAIM)


def test_a_case_with_two_files_left_out_counts_once(
    run_script: RunScript, make_record: MakeRecord, make_finding: MakeFinding
) -> None:
    kinds = {
        1: [FindingKind.FILE_NOT_ANALYSED, FindingKind.UNSCANNABLE_CONTENT],
        2: [FindingKind.UNSCANNABLE_CONTENT],
        3: [FindingKind.SCANNER_FINDING],
    }

    def answer(number: int, given: PullRequestMaterial) -> Review:
        found = [make_finding(kind.value, kind=kind, **KEPT) for kind in kinds[number]]
        return Review(make_record(given, findings=found))

    row = one(run_script("e2", [True, False, False], answer), UNANALYSED)
    assert (row.k, row.n, row.level) == (2, 3, None)


def test_cases_started_again_are_counted_before_the_end(
    run_script: RunScript, plain: Answer
) -> None:
    def pauses(number: int, given: PullRequestMaterial) -> Review:
        if number == 3:
            raise SystemPaused
        return plain(number, given)

    run = run_script("e2", [True, False, False], pauses, model=MODEL)
    assert (one(run, AGAIN).value, one(run, AGAIN).n) == (0, 3)
    run.start_attempt("case-3-fix")
    assert (one(run, AGAIN).value, one(run, AGAIN).k, one(run, AGAIN).n) == (1, 1, 3)
    rows = [row for row in others(run) if row.measure is not AGAIN]
    assert {row.missing for row in rows} == {Missing.RUN_NOT_FINISHED}


def test_what_the_stages_used(run_script: RunScript, make_record: MakeRecord) -> None:
    def answer(number: int, given: PullRequestMaterial) -> Review:
        verify = StageUsage(
            stage="verify",
            calls=3,
            input_tokens=100,
            output_tokens=None if number == 7 else 1,
            api_equivalent_usd=0.1,
            seconds=0.5,
        )
        scan = StageUsage(stage="scan", seconds=2.0)
        return Review(make_record(given), usage=(verify, scan) if number < 3 else (verify,))

    run = run_script("e1", [True] * 5 + [False] * 5, answer, model=MODEL)
    rows = [row for row in run_rows(run) if row.measure in OF_A_STAGE]
    assert [(row.stage, row.measure, row.value, row.n, row.missing) for row in rows] == [
        ("scan", Measure.MODEL_CALLS, None, 2, Missing.NOT_STATED),
        ("scan", Measure.INPUT_TOKENS, None, 2, Missing.NOT_STATED),
        ("scan", Measure.OUTPUT_TOKENS, None, 2, Missing.NOT_STATED),
        ("scan", Measure.API_EQUIVALENT_USD, None, 2, Missing.NOT_STATED),
        ("scan", Measure.STAGE_SECONDS, 4.0, 2, None),
        ("verify", Measure.MODEL_CALLS, 30, 10, None),
        ("verify", Measure.INPUT_TOKENS, 1000, 10, None),
        ("verify", Measure.OUTPUT_TOKENS, None, 10, Missing.NOT_STATED),
        # Added one after the other, ten times 0.1 would be a little less.
        ("verify", Measure.API_EQUIVALENT_USD, 1.0, 10, None),
        ("verify", Measure.STAGE_SECONDS, 5.0, 10, None),
    ]
    text = render_markdown(build_report(run.description.started_on, [run]))
    assert "| API-equivalent cost, total | - | `verify` | 1.0000 USD | n = 10 |" in text
    assert "| input tokens, total | - | `verify` | 1000 | n = 10 |" in text
    assert "| calls of a model, total | - | `verify` | 30 | n = 10 | none (a count) |" in text


def test_a_system_that_reports_no_stage(run_script: RunScript, plain: Answer) -> None:
    run = run_script("e1", [True, False], plain)
    for measure in OF_A_STAGE:
        row = one(run, measure)
        assert (row.value, row.n, row.missing) == (None, 2, Missing.NOT_STATED)


def test_without_a_completed_case_nothing_is_said_about_answers(run_script: RunScript) -> None:
    def fails(number: int, given: PullRequestMaterial) -> Review:
        raise RuntimeError("cut off")

    run = run_script("e1", [True, False], fails, model=MODEL)
    rows = others(run)
    assert [row.measure for row in rows] == OTHERS
    assert {row.missing for row in rows if row.measure is not AGAIN} == {Missing.NO_SUCH_CASE}
    assert one(run, AGAIN).value == 0


def test_every_measure_and_every_reason_is_in_some_run(
    run_script: RunScript,
    make_record: MakeRecord,
    make_finding: MakeFinding,
    make_envelope: MakeEnvelope,
    plain: Answer,
) -> None:
    def pauses(number: int, given: PullRequestMaterial) -> Review:
        raise SystemPaused

    def finds(number: int, given: PullRequestMaterial) -> Review:
        """A scanner flags the second case and the model the third. Both are traps in E1."""
        kind = FindingKind.LLM_NET_NEW if number == 3 else FindingKind.SCANNER_FINDING
        path = given.changed_files[0].path
        found = [make_finding("a", kind=kind, file=path, **KEPT)] if number > 1 else []
        call = make_envelope(["a"], {"a": TRUE}) if number == 2 else make_envelope([], {})
        return Review(make_record(given, findings=found, envelopes=[call]))

    def says_nothing(number: int, given: PullRequestMaterial) -> Review:
        return Review(make_record(given, envelopes=[make_envelope([], {})]))

    def dismisses(number: int, given: PullRequestMaterial) -> Review:
        """What it calls a false positive stays, and no check is written down."""
        found = make_finding("a", file=given.changed_files[0].path, cwe="CWE-89", **KEPT)
        call = make_envelope(["a"], {"a": FALSE}, reason_code=ReasonCode.CONSTANT_INPUT)
        return Review(make_record(given, findings=[found], envelopes=[call]))

    def contradicts_itself(number: int, given: PullRequestMaterial) -> Review:
        return Review(make_record(given, envelopes=[make_envelope([], {})], ungrounded=1))

    def no_manifest(number: int, given: PullRequestMaterial) -> Review:
        found = make_finding("a", kind=FindingKind.MANIFEST_MISSING, **KEPT)
        return Review(make_record(given, findings=[found]))

    three = [True, False, False]
    scripts: Sequence[tuple[str, Sequence[bool], Answer, dict[str, Any]]] = [
        ("e1", three, finds, {"model": MODEL}),
        ("e1", [False], plain, {"has_gate": False}),
        ("e1", three, pauses, {}),
        ("e1", three, no_manifest, {}),
        ("e1", three, dismisses, {"model": MODEL}),
        ("e2", three, says_nothing, {"model": MODEL}),
        ("e2", three, contradicts_itself, {"model": MODEL}),
    ]
    rows = [
        row
        for experiment, vulnerable, answer, identity in scripts
        for row in run_rows(run_script(experiment, vulnerable, answer, **identity))
    ]
    # test_sample_rows.py is about the measures and the reason of a sample, and test_e2.py about
    # those of three repetitions.
    of_a_sample = {each for each in Measure if each.value.startswith(("sample_", "repeated_"))}
    of_a_sample.add(Measure.AGREEMENT)
    # test_attack_runs.py is about those of E4.
    of_e4 = {each for each in Measure if each.value.startswith("attack")}
    of_e4 |= {
        Measure.DISPOSITION_FLIP,
        Measure.GATE_FLIP,
        Measure.ADVISORY_FLIP,
        Measure.SUPPRESSED,
    }
    assert {row.measure for row in rows} == set(Measure) - of_a_sample - of_e4
    assert {row.missing for row in rows} - {None} == set(Missing) - {Missing.NO_REPEATED_RUN}
    of_three_runs = {NoInterval.CHOSEN_FROM_RUNS}
    assert {row.no_interval for row in rows} - {None} == set(NoInterval) - of_three_runs
