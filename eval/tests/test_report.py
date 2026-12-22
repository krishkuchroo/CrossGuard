"""The report: made from stored runs, shown from its rows, and with nothing else in it.

The runs are made by hand from at most three invented cases. No number here is a result.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from contextlib import suppress
from datetime import date
from pathlib import Path

import pytest

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    LineRange,
    Novelty,
    Provider,
    Resolution,
    ResolutionReason,
    RunRecord,
    Severity,
)
from crossguard_eval.material import ExperimentCases
from crossguard_eval.report import (
    MEASURE_TITLES,
    MISSING_WORDS,
    NO_INTERVAL_WORDS,
    Report,
    build_report,
    render_markdown,
    write_report,
)
from crossguard_eval.runner import run_cases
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
from crossguard_eval.store import StoredRun, create_run, describe_run
from crossguard_eval.system import (
    ModelIdentity,
    PullRequestMaterial,
    Review,
    System,
    SystemIdentity,
    SystemPaused,
)

type MakeE1Cases = Callable[[Sequence[tuple[int, str, bool, int]]], ExperimentCases]
type MakeRecord = Callable[..., RunRecord]
type MakeScripted = Callable[..., System]
type RunAnswers = Callable[..., StoredRun]
type RunScript = Callable[..., StoredRun]

DAY = date(2026, 1, 2)
COMMIT = "a" * 40
MODEL = ModelIdentity(
    provider=Provider.OLLAMA, model_id="example-model-1", prompt_version="verifier-0"
)
# It would end a cell, a code span and a line, and start a heading, a link and a screen control.
HOSTILE = "zzz | `b`\n# c [d](http://example.invalid) \x1b[2J"


@pytest.fixture
def run_answers(
    tmp_path: Path, e1_cases: MakeE1Cases, make_record: MakeRecord, make_scripted: MakeScripted
) -> RunAnswers:
    """Run three cases and give the stored run. Each word says what the system does with one."""
    cases = e1_cases(((1, "cmdi", True, 78), (2, "hash", False, 328), (3, "hash", True, 328)))
    finding = Finding(
        fingerprint="zzz",
        finding_id="zzz:0",
        source=FindingSource.SCANNER,
        finding_class=FindingClass.SAST,
        kind=FindingKind.SCANNER_FINDING,
        tool="zzz" + HOSTILE,
        rule_id="zzz" + HOSTILE,
        cwe="CWE-78",
        severity=Severity.HIGH,
        file=HOSTILE,
        lines=LineRange(start=1, end=1),
        novelty=Novelty.NEW,
        resolution=Resolution.BLOCKING,
        resolution_reason=ResolutionReason.OPEN,
    )

    def make(*answers: str, name: str = "scripted", selected: int = 3) -> StoredRun:
        script = iter(answers)

        def answer(pull_request: PullRequestMaterial) -> Review:
            match next(script):
                case "completed":
                    return Review(make_record(pull_request, findings=[finding]))
                case "incomplete":
                    reason = AnalysisNotObtainedReason.PROVIDER_FAILED
                    return Review(make_record(pull_request, reason=reason))
                case "failed":
                    raise RuntimeError(HOSTILE)
                case _:
                    raise SystemPaused

        system = make_scripted(answer, name=name, model=MODEL)
        description = describe_run(cases, cases.cases[:selected], system.identity, DAY)
        run = create_run(tmp_path, description)
        with suppress(SystemPaused):
            run_cases(run, cases, system, lambda line: None)
        return run

    return make


def shown(run: StoredRun) -> str:
    return render_markdown(build_report(DAY, [run]))


def row_line(row: Row, run: StoredRun) -> list[str]:
    """The cells of the table line of a row, put behind the rows of a run."""
    report = build_report(DAY, [run])
    [each] = report.runs
    rows = (*each.rows, row)
    report = report.model_copy(update={"runs": (each.model_copy(update={"rows": rows}),)})
    line = [line for line in render_markdown(report).splitlines() if line.startswith("| ")][-1]
    cells = line.removeprefix("| ").removesuffix(" |").split(" | ")
    assert len(cells) == 10
    return cells


def test_every_member_has_its_words() -> None:
    assert MEASURE_TITLES.keys() == set(Measure)
    assert MISSING_WORDS.keys() == set(Missing)
    assert NO_INTERVAL_WORDS.keys() == set(NoInterval)
    for words in (MEASURE_TITLES, MISSING_WORDS, NO_INTERVAL_WORDS):
        assert len(set(words.values())) == len(words)
        assert all("|" not in text and "\n" not in text for text in words.values())


def test_a_clean_change_is_never_called_a_false_positive() -> None:
    assert MEASURE_TITLES[Measure.CLEAN_FLAGGED] == "clean changes flagged"
    others = {Measure.FALSE_POSITIVE_RATE, Measure.FALSE_POSITIVE_REDUCTION, Measure.SCORE}
    of_e2 = [title for measure, title in MEASURE_TITLES.items() if measure not in others]
    assert [title for title in of_e2 if "false" in title or "wrong" in title] == []


def test_a_finished_run_without_a_remark(run_answers: RunAnswers) -> None:
    run = run_answers("completed", "completed", "completed")
    text = shown(run)
    assert text.startswith(
        f"""# Evaluation report of 2026-01-02

## `e1-scripted`

- Experiment: `e1`
- Suite: `owasp-benchmark-python` at `{COMMIT}`
- System: `scripted`, version `0.0.1`
- Model: `example-model-1` from `ollama`, prompt version `verifier-0`
- Rule revision: `rules-1`
- Started on: 2026-01-02
- Tool version: `{run.description.tool_version}`
- SHA-256 of the cases: `{run.description.cases_sha256}`

| Measure | Level | Category or stage | Value | k of n | 95% interval | Model | Prompt | Benchmark \
| Rules |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cases selected from the suite | - | - | 3 | 3 of 3 | none (a count) | `example-model-1` | \
`verifier-0` | `aaaaaaaaaaaa` | `rules-1` |
"""
    )
    times = [line for line in text.splitlines() if line.startswith("| time per case")]
    assert len(times) == 2
    assert all("missing" not in line for line in times)


def test_a_measure_of_a_category_names_it(run_answers: RunAnswers) -> None:
    lines = shown(run_answers("completed", "completed", "completed")).splitlines()
    context = "`none` | `none` | `aaaaaaaaaaaa` | `rules-1` |"
    # The scripted finding is in another file, so nothing is flagged.
    for line in (
        "| true positive rate | raw | `hash` | 0.0% | 0 of 1 | 0.0% to 79.3% ",
        "| false positive rate | raw | `cmdi` | missing (no completed case of this kind) | n = 0 "
        "| none (no value) ",
        "| score: true minus false positive rate | raw | `hash` | 0.0% | 0 of 1 against 0 of 1 "
        "| -79.3% to 79.3% ",
        "| score: true minus false positive rate | raw | `cmdi` "
        "| missing (no completed case of this kind) | - | none (no value) ",
    ):
        assert f"{line}| {context}" in lines


def test_an_unfinished_run_shows_its_progress_and_no_measure(run_answers: RunAnswers) -> None:
    text = shown(run_answers("completed", "failed", "paused"))
    assert "The run is not finished: 2 of 3 cases have an outcome." in text
    lines = [line for line in text.splitlines() if line.startswith("| time per case")]
    assert len(lines) == 2
    for line in lines:
        assert "| missing (the run is not finished) |" in line
        assert "none (no value)" in line
    assert "| cases open | - | - | 1 | 1 of 3 |" in text


def test_cases_that_are_not_completed_are_said(run_answers: RunAnswers) -> None:
    text = shown(run_answers("incomplete", "failed", "completed"))
    assert "Not every case is completed: 1 incomplete, 1 failed." in text
    assert "The measures are over the completed ones." in text
    assert "not finished" not in text


def test_a_selection_is_said(run_answers: RunAnswers) -> None:
    text = shown(run_answers("completed", "completed", selected=2))
    assert "a selection of 2 of the 3 cases of the suite" in text
    assert "a selection" not in shown(run_answers("completed", "completed", "completed"))


def test_only_a_control_is_called_one(run_answers: RunAnswers) -> None:
    sentence = "check the evaluation code and say nothing about CrossGuard"
    control = run_answers("completed", "completed", "completed", name="silent-control")
    assert sentence in shown(control)
    assert build_report(DAY, [control]).runs[0].control is True
    other = run_answers("completed", "completed", "completed")
    assert sentence not in shown(other)
    assert build_report(DAY, [other]).runs[0].control is False


def test_a_report_of_e1_says_why_else_a_trap_can_be_blocked(
    run_script: RunScript, make_record: MakeRecord
) -> None:
    def answer(number: int, given: PullRequestMaterial) -> Review:
        return Review(make_record(given))

    sentence = "for a weakness that the benchmark does not judge"
    for experiment in ("e1", "e2"):
        run = run_script(experiment, [True, False], answer)
        assert (sentence in shown(run)) == (experiment == "e1")


def test_no_text_of_a_record_is_in_a_report(run_answers: RunAnswers) -> None:
    run = run_answers("completed", "failed", "completed")
    stored = "".join(path.read_text() for path in (run.directory / "outcomes").iterdir())
    assert stored.count("zzz") > 3
    path = write_report(run.directory.parents[1], DAY)
    for file in (path, path.with_suffix(".json")):
        text = file.read_text("utf-8")
        assert "zzz" not in text
        assert "example.invalid" not in text


def test_the_same_runs_give_the_same_files(run_answers: RunAnswers) -> None:
    runs = [run_answers("completed", "failed", "completed") for _ in range(2)]
    results = runs[0].directory.parents[1]
    path = write_report(results, DAY)
    assert path == results / "2026-01-02" / "report.md"
    before = path.read_bytes(), path.with_suffix(".json").read_bytes()
    assert write_report(results, DAY) == path
    assert (path.read_bytes(), path.with_suffix(".json").read_bytes()) == before

    report = Report.model_validate_json(before[1])
    assert report == build_report(DAY, runs)
    assert render_markdown(report) == render_markdown(report) == before[0].decode()


def test_how_a_row_is_shown(run_answers: RunAnswers) -> None:
    run = run_answers("completed", "completed", "completed")
    identity = SystemIdentity(
        name="scripted", version="1", rule_revision="rules-1", model=MODEL, has_gate=True
    )
    rows = RowMaker(identity, COMMIT, finished=True)
    count = rows.amount(Measure.CASES_OPEN, 5, 2, Unit.FINDINGS, level=Level.GATE, category="hash")
    assert row_line(count, run) == [
        "cases open",
        "gate",
        "`hash`",
        "5",
        "n = 2",
        "none (a count)",
        "`example-model-1`",
        "`verifier-0`",
        "`aaaaaaaaaaaa`",
        "`rules-1`",
    ]

    def cells(value: float, unit: Unit) -> list[str]:
        return row_line(rows.amount(Measure.CASES_OPEN, value, 2, unit, stage="scan"), run)[2:6]

    measured = "none (a measurement)"
    assert cells(1.236, Unit.SECONDS) == ["`scan`", "1.24 s", "n = 2", measured]
    assert cells(0.12345, Unit.USD) == ["`scan`", "0.1235 USD", "n = 2", measured]
    assert cells(1200, Unit.TOKENS) == ["`scan`", "1200", "n = 2", measured]

    share = count.model_copy(
        update={
            "value": -0.0001,
            "unit": Unit.DIFFERENCE,
            "k": 1,
            "n": 4,
            "against_k": 2,
            "against_n": 8,
            "interval": Interval(method="newcombe", low=-0.25, high=0.125),
            "no_interval": None,
        }
    )
    assert row_line(share, run)[3:6] == ["0.0%", "1 of 4 against 2 of 8", "-25.0% to 12.5%"]
    absent = rows.missing(Measure.CASES_OPEN, Missing.NOT_STATED, Unit.TOKENS)
    assert row_line(absent, run)[3:6] == [
        "missing (the system did not state it for every case)",
        "-",
        "none (no value)",
    ]
