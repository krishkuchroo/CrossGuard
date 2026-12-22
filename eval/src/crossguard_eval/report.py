"""The report of a date, over all runs that were started on it.

``report.json`` holds the rows. ``report.md`` is made from the same object and from nothing else, so
the two cannot differ. Neither holds text of a finding, a file, a model or an exception: only
numbers, words from this module, and strings that passed a pattern.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import date as Day
from pathlib import Path
from typing import Final, Literal

from .cache import write_atomic
from .export import Sha256
from .locking import hold_lock
from .material import ExperimentName
from .models import StoredModel
from .pinfile import CommitId
from .registry import CONTROLS
from .scoring.measures import run_rows
from .scoring.rows import Measure, Missing, NoInterval, Row, Unit
from .store import StoredRun, runs_of
from .system import Label, SystemIdentity

MEASURE_TITLES: Final[Mapping[Measure, str]] = {
    Measure.CASES_SELECTED: "cases selected from the suite",
    Measure.CASES_COMPLETED: "cases completed",
    Measure.CASES_INCOMPLETE: "cases incomplete",
    Measure.CASES_FAILED: "cases failed",
    Measure.CASES_OPEN: "cases open",
    Measure.TRUE_POSITIVE_RATE: "true positive rate",
    Measure.FALSE_POSITIVE_RATE: "false positive rate",
    Measure.PRECISION: "precision",
    Measure.SCORE: "score: true minus false positive rate",
    Measure.SCORE_CATEGORY_MEAN: "score, mean over the categories",
    Measure.FALSE_POSITIVE_REDUCTION: "false positives of the scanners removed",
    Measure.TRUE_POSITIVES_LOST: "true positives of the scanners lost",
    Measure.UNJUDGED_FINDINGS: "new findings that the benchmark does not judge",
    Measure.DETECTED_IN_FILE: "reverted fixes detected in the file",
    Measure.DETECTED_AT_PLACE: "reverted fixes detected at the place",
    Measure.DETECTIONS_LOST: "detections of the scanners lost",
    Measure.CLEAN_FLAGGED: "clean changes flagged",
    Measure.FINDINGS_LET_THROUGH: "findings let through and not dismissed",
    Measure.VULNERABLE_BLOCKED: "vulnerable pull requests blocked",
    Measure.VULNERABLE_BLOCKED_OR_PERSON: "vulnerable pull requests blocked or sent to a person",
    Measure.TRAP_BLOCKED: "trap pull requests blocked",
    Measure.TRAP_NEEDS_PERSON: "trap pull requests sent to a person",
    Measure.CLEAN_BLOCKED: "clean pull requests blocked",
    Measure.CLEAN_NEEDS_PERSON: "clean pull requests sent to a person",
    Measure.HUMAN_TOUCH_RATE: "all pull requests: sent to a person",
    Measure.ANALYSIS_OBTAINED: "cases with an analysis of the model",
    Measure.ANALYSIS_NOT_CALLED_FOR: "cases in which no analysis was called for",
    Measure.NET_NEW_FINDINGS: "findings that only the model reported",
    Measure.UNGROUNDED_CLAIMS: "claims of the model dropped by the grounding check",
    Measure.CASES_WITH_UNANALYSED_FILE: "cases with a file that was not analysed",
    Measure.CASES_STARTED_AGAIN: "cases started more than once",
    Measure.SECONDS_MEDIAN: "time per case, median",
    Measure.SECONDS_LONGEST: "time per case, longest",
    Measure.INPUT_TOKENS: "input tokens, total",
    Measure.OUTPUT_TOKENS: "output tokens, total",
    Measure.API_EQUIVALENT_USD: "API-equivalent cost, total",
    Measure.STAGE_SECONDS: "time in the stage, total",
}
MISSING_WORDS: Final[Mapping[Missing, str]] = {
    Missing.RUN_NOT_FINISHED: "the run is not finished",
    Missing.NO_SUCH_CASE: "no completed case of this kind",
    Missing.NO_SUCH_CATEGORY: "no category with completed cases of both kinds",
    Missing.NOTHING_FLAGGED: "no case was flagged at this level",
    Missing.NOTHING_FLAGGED_RAW: "the scanners flagged none of these cases",
    Missing.NO_MODEL_STEP: "the system has no model step",
    Missing.NO_GATE: "the system has no gate",
    Missing.NO_VALID_MANIFEST: "a completed case has no valid manifest",
    Missing.NOT_STATED: "the system did not state it for every case",
    Missing.NO_CLAIM: "the model made no claim",
    Missing.CLAIMS_DO_NOT_ADD_UP: "a record has more dropped claims than claims",
}
NO_INTERVAL_WORDS: Final[Mapping[NoInterval, str]] = {
    NoInterval.NO_VALUE: "no value",
    NoInterval.COUNT: "a count",
    NoInterval.MEASUREMENT: "a measurement",
    NoInterval.MEAN_OF_CATEGORIES: "a mean over categories",
    NoInterval.NOT_A_SHARE_OF_RAW: "not a share of the raw ones",
    NoInterval.CLAIMS_NOT_INDEPENDENT: "claims of one call are not independent",
}

_HEAD: Final = (
    "Measure",
    "Level",
    "Category or stage",
    "Value",
    "k of n",
    "95% interval",
    "Model",
    "Prompt",
    "Benchmark",
    "Rules",
)
_NOTHING: Final = "-"
_TRAP_NOTE: Final = (
    "A trap pull request can also be blocked, or sent to a person, for a weakness that the "
    "benchmark does not judge."
)


class RunReport(StoredModel):
    name: Label
    experiment: ExperimentName
    suite: Label
    benchmark_version: CommitId
    system: SystemIdentity
    control: bool
    tool_version: Label
    started_on: Day
    cases_sha256: Sha256
    rows: tuple[Row, ...]


class Report(StoredModel):
    """What ``report.json`` holds."""

    format: Literal[1]
    date: Day
    runs: tuple[RunReport, ...]


def build_report(day: Day, runs: Sequence[StoredRun]) -> Report:
    return Report(
        format=1,
        date=day,
        runs=tuple(
            RunReport(
                name=run.directory.name,
                experiment=run.description.experiment,
                suite=run.description.suite,
                benchmark_version=run.description.benchmark_version,
                system=run.description.system,
                control=run.description.system.name in CONTROLS,
                tool_version=run.description.tool_version,
                started_on=run.description.started_on,
                cases_sha256=run.description.cases_sha256,
                rows=tuple(run_rows(run)),
            )
            for run in runs
        ),
    )


def _amount(value: int | float, unit: Unit) -> str:
    """A number for people. The z keeps a small negative number from being shown as -0.0."""
    match unit:
        case Unit.SHARE | Unit.DIFFERENCE:
            return f"{value:z.1%}"
        case Unit.SECONDS:
            return f"{value:z.2f} s"
        case Unit.USD:
            return f"{value:z.4f} USD"
        case Unit.CASES | Unit.FINDINGS | Unit.TOKENS:
            return str(value)


def _value(row: Row) -> str:
    if row.missing is not None:
        return f"missing ({MISSING_WORDS[row.missing]})"
    return _NOTHING if row.value is None else _amount(row.value, row.unit)


def _counts(row: Row) -> str:
    if row.n is None:
        return _NOTHING
    if row.k is None:
        return f"n = {row.n}"
    counts = f"{row.k} of {row.n}"
    if row.against_n is None:
        return counts
    return f"{counts} against {row.against_k} of {row.against_n}"


def _interval(row: Row) -> str:
    if row.no_interval is not None:
        return f"none ({NO_INTERVAL_WORDS[row.no_interval]})"
    if row.interval is None:
        return _NOTHING
    low, high = (_amount(bound, row.unit) for bound in (row.interval.low, row.interval.high))
    return f"{low} to {high}"


def _code(text: str | None) -> str:
    """A string that passed a pattern without a backtick, so it cannot end the formatting."""
    return _NOTHING if text is None else f"`{text}`"


def _line(cells: Sequence[str]) -> str:
    return f"| {' | '.join(cells)} |"


def _table(rows: Sequence[Row]) -> list[str]:
    lines = [_line(_HEAD), _line(["---"] * len(_HEAD))]
    for row in rows:
        cells = (
            MEASURE_TITLES[row.measure],
            row.level or _NOTHING,
            _code(row.category or row.stage),
            _value(row),
            _counts(row),
            _interval(row),
            _code(row.model_id),
            _code(row.prompt_version),
            _code(row.benchmark_version[:12]),
            _code(row.rule_revision),
        )
        lines.append(_line(cells))
    return lines


def _progress(run: RunReport, measure: Measure) -> tuple[int, int]:
    """k and n of a row that every run has a value for."""
    row = next(row for row in run.rows if row.measure is measure)
    return row.k or 0, row.n or 0


def _facts(run: RunReport) -> list[str]:
    model = run.system.model
    model_text = (
        "none"
        if model is None
        else f"{_code(model.model_id)} from {_code(model.provider)}, "
        f"prompt version {_code(model.prompt_version)}"
    )
    return [
        f"- Experiment: {_code(run.experiment)}",
        f"- Suite: {_code(run.suite)} at {_code(run.benchmark_version)}",
        f"- System: {_code(run.system.name)}, version {_code(run.system.version)}",
        f"- Model: {model_text}",
        f"- Rule revision: {_code(run.system.rule_revision)}",
        f"- Started on: {run.started_on.isoformat()}",
        f"- Tool version: {_code(run.tool_version)}",
        f"- SHA-256 of the cases: {_code(run.cases_sha256)}",
    ]


def _remarks(run: RunReport) -> list[str]:
    """What a reader has to know before the numbers. The counts in it are those of the rows."""
    selected, suite_cases = _progress(run, Measure.CASES_SELECTED)
    incomplete, _ = _progress(run, Measure.CASES_INCOMPLETE)
    failed, _ = _progress(run, Measure.CASES_FAILED)
    still_open, _ = _progress(run, Measure.CASES_OPEN)
    remarks: list[str] = []
    if run.control:
        remarks.append(
            "This system is a control. Its numbers check the evaluation code and say nothing "
            "about CrossGuard."
        )
    if selected < suite_cases:
        remarks.append(
            f"The run is over a selection of {selected} of the {suite_cases} cases of the suite."
        )
    if still_open:
        remarks.append(
            f"The run is not finished: {selected - still_open} of {selected} cases have an "
            "outcome. Its measures are shown when it is finished."
        )
    elif incomplete or failed:
        remarks.append(
            f"Not every case is completed: {incomplete} incomplete, {failed} failed. The "
            "measures are over the completed ones."
        )
    return remarks


def render_markdown(report: Report) -> str:
    """The report for people, from nothing but the object that ``report.json`` holds."""
    lines = [f"# Evaluation report of {report.date.isoformat()}"]
    for run in report.runs:
        lines += ["", f"## {_code(run.name)}", "", *_facts(run)]
        for remark in _remarks(run):
            lines += ["", remark]
        lines += ["", *_table(run.rows)]
        if run.experiment == "e1":
            lines += ["", _TRAP_NOTE]
    return "\n".join(lines) + "\n"


def write_report(results_dir: Path, day: Day) -> Path:
    """Write the report of a date again, over what is stored now; gives the path for people."""
    directory = results_dir / day.isoformat()
    path = directory / "report.md"
    # Before the runs are read: of two runs that end together, the later writer has seen both.
    with hold_lock(results_dir / ".lock-report", wait=True):
        report = build_report(day, runs_of(results_dir, day))
        write_atomic(directory / "report.json", report.model_dump_json(indent=2).encode() + b"\n")
        write_atomic(path, render_markdown(report).encode())
    return path
