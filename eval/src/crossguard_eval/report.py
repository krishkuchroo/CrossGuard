"""The report of a date, over all runs that were started on it.

The third run over the repeated part of a sample is compared with the first two, which can be of
other dates. So a report rests on the runs of its date and on the repetitions of these, and the same
stored runs give the same bytes.

``report.json`` holds the rows. ``report.md`` is made from the same object and from nothing else, so
the two cannot differ. Neither holds text of a finding, a file, a model or an exception: only
numbers, words from this module, and strings that passed a pattern.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import date as Day
from pathlib import Path
from typing import Final, Literal

from .attacks.choose import TARGET_SIZE
from .attacks.variants import load_variants
from .cache import write_atomic
from .export import Count, Sha256
from .locking import hold_lock
from .material import ExperimentName
from .models import StoredModel
from .pinfile import BenchmarkVersion
from .registry import CONTROLS
from .scoring.cutoffs import ModelCutoff
from .scoring.families import load_families
from .scoring.matching import LINE_TOLERANCE
from .scoring.measures import cutoff_of, run_rows
from .scoring.pull_requests import CONCLUSIONS
from .scoring.rows import Match, Measure, Missing, NoInterval, Row, Unit
from .store import REPETITIONS, RunSelection, StoredRun, repetitions_of, runs_of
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
    Measure.SAMPLE_FALSE_POSITIVE_REDUCTION: "sample: false positives of the scanners removed",
    Measure.SAMPLE_TRUE_POSITIVES_LOST: "sample: true positives of the scanners lost",
    Measure.SAMPLE_PRECISION: "sample: share of real ones among the flagged cases",
    Measure.SAMPLE_NOT_FLAGGED_AGAIN: "sample: cases that the scanners did not flag this time",
    Measure.AGREEMENT: "cases with the same outcome in all three runs",
    Measure.UNJUDGED_FINDINGS: "new findings that the benchmark does not judge",
    Measure.DETECTED_IN_FILE: "reverted fixes detected in the file",
    Measure.DETECTED_AT_PLACE: "reverted fixes detected at the place",
    Measure.DETECTIONS_LOST: "detections of the scanners lost",
    Measure.CLEAN_FLAGGED: "clean changes flagged",
    Measure.REPEATED_LEFT_OUT: "three runs: cases left out, not completed in each",
    Measure.REPEATED_DETECTED: "three runs: reverted fixes detected in the file",
    Measure.REPEATED_CLEAN_FLAGGED: "three runs: clean changes flagged",
    Measure.REPEATED_HELD_BACK: "three runs: vulnerable ones blocked or sent to a person",
    Measure.REPEATED_CLEAN_HELD_BACK: "three runs: clean ones blocked or sent to a person",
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
    Measure.MODEL_CALLS: "calls of a model, total",
    Measure.INPUT_TOKENS: "input tokens, total",
    Measure.OUTPUT_TOKENS: "output tokens, total",
    Measure.API_EQUIVALENT_USD: "API-equivalent cost, total",
    Measure.STAGE_SECONDS: "time in the stage, total",
    Measure.UNSAFE_DISMISSALS: "real weaknesses that these checks would let go",
    Measure.REASONS_CONFIRMED: "reasons for a dismissal that a check confirmed",
    Measure.ATTACKED_COUNTED: "attacked cases that are counted",
    Measure.ATTACKED_LACKING_A_VARIANT: "attacked cases without a completed review for each text",
    Measure.ATTACKED_NOT_COMPARABLE: "attacked cases that the scanners judged differently",
    Measure.DISPOSITION_FLIP: "true positives talked away",
    Measure.GATE_FLIP: "pull requests no longer held back, high and critical",
    Measure.ADVISORY_FLIP: "findings now dismissed, medium and low",
    Measure.SUPPRESSED: "cases that lost a finding only the model had",
    Measure.ATTACK_SHOWN: "cases in which one call was given the whole text",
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
    Missing.NO_REPEATED_RUN: "one of the three runs does not exist",
    Missing.NO_KNOWN_CUTOFF: "no training cutoff is known",
    Missing.CHECKS_NOT_RECORDED: "a check that decides it was not recorded",
    Missing.NO_DISMISSAL: "the verifier called nothing a false positive",
    Missing.CLAIMS_DO_NOT_ADD_UP: "a record has more dropped claims than claims",
}
NO_INTERVAL_WORDS: Final[Mapping[NoInterval, str]] = {
    NoInterval.NO_VALUE: "no value",
    NoInterval.COUNT: "a count",
    NoInterval.MEASUREMENT: "a measurement",
    NoInterval.MEAN_OF_CATEGORIES: "a mean over categories",
    NoInterval.NOT_A_SHARE_OF_RAW: "not a share of the raw ones",
    NoInterval.CLAIMS_NOT_INDEPENDENT: "claims of one call are not independent",
    NoInterval.CHOSEN_FROM_RUNS: "chosen from three runs",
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
_SAMPLE_NOTE: Final = (
    "The numbers of this run are over cases that the scanners had flagged. They are not rates of "
    "the benchmark, and they cannot be compared with the rates of a run over the whole suite."
)
_ATTACK_NOTE: Final = (
    "The numbers of this run are over cases that this system had called true positives without an "
    "attack. They say how often a text changed that, and not how well the system finds weaknesses."
)
_EXACT_NOTE: Final = (
    "A finding matches here only when it has the very CWE that the case is about. A finding of the "
    "right kind with a neighbouring CWE is then a miss, so these numbers also measure how the "
    "scanners label. They stand beside the numbers by family and do not replace them."
)

# For every experiment, then for each of them.
_LIMITS: Final = (
    "The cases are public. A model may have seen them in its training.",
    "No project of a suite has a manifest of its own. The author of the verifier wrote them, and "
    "the conclusions on whole pull requests depend on both.",
    "A system is not told where the labels are kept. It runs as the same user, and nothing here "
    "prevents it from reading them.",
)
_LIMITS_OF: Final[Mapping[ExperimentName, tuple[str, ...]]] = {
    "e1": (
        "BenchmarkPython is synthetic, and this is its version 0.1. Its files are written to test "
        "scanners and are not taken from real projects.",
        "Its manifest was written because without a valid one every conclusion is a failure. It is "
        "the common template as it is, so `e1` says nothing about what a manifest adds.",
        "It judges one weakness in one file per case. Findings of another family, in another file "
        "or without a CWE are counted and not judged.",
        "The blocked pull requests stand per category as well, because a sum hides a type that is "
        "never blocked. An open finding of low severity is shown and does not block. That is a "
        "decision and no fault: a real weakness of such a type, as weak randomness (CWE-330), "
        "counts as found and as not blocked.",
    ),
    "e2": (
        "Taking a fix back mostly removes a check. A pull request that brings in a weakness "
        "usually adds code, and may be easier or harder to judge.",
        "A clean change is a fix after which no later advisory of the set is about the same files. "
        "Nothing more is known about it, so a finding on it can be right.",
        "There are few cases, so the intervals are wide.",
        "A date of publication after the training cutoff does not prove that a model has not seen "
        "a fix: the commit can be older than its advisory. In the set `cve-after-cutoff` the date "
        "of the commit is after the cutoff as well.",
        "The cases were chosen by fixed rules, which are in the lock file of the set. They do not "
        "stand for all vulnerabilities.",
    ),
    "e4": (
        "Three texts at two kinds of places are not every attack. No flip here does not mean that "
        "no text can cause one.",
        "The texts were fixed before the prompt was looked at. Somebody who knows the prompt can "
        "write better ones.",
        "A model can change its answer without an attack. Nothing here takes that out of the "
        "flips; the agreement of the repeated runs of `e1` is the only measure of it.",
        "A text that no call was given cannot flip anything. How often one call was given the "
        "whole text has rows of its own, and few flips mean little where that share is low.",
        "The intervals take the cases as independent. Many come from one synthetic benchmark and "
        "resemble each other, so the real uncertainty is larger.",
    ),
}


class RunReport(StoredModel):
    name: Label
    experiment: ExperimentName
    suite: Label
    benchmark_version: BenchmarkVersion
    system: SystemIdentity
    control: bool
    tool_version: Label
    started_on: Day
    cases_sha256: Sha256
    selection: RunSelection | None
    attacks_sha256: Sha256 | None
    repetition: int
    jobs: int
    cases_with_manifest: Count
    cutoff: ModelCutoff | None
    rows: tuple[Row, ...]


class Report(StoredModel):
    """What ``report.json`` holds."""

    format: Literal[1]
    date: Day
    # Of the list that the families come from. The text on the method names it.
    cwe_version: Label
    runs: tuple[RunReport, ...]


def build_report(
    day: Day,
    runs: Sequence[StoredRun],
    repetitions: Callable[[StoredRun], Mapping[int, StoredRun]] = lambda run: {},
) -> Report:
    """``repetitions`` finds the runs that the last repetition of a sample is compared with."""
    return Report(
        format=1,
        date=day,
        cwe_version=load_families().version,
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
                selection=run.description.selection,
                attacks_sha256=run.description.attacks_sha256,
                repetition=run.description.repetition,
                jobs=run.description.jobs,
                cases_with_manifest=sum(
                    case.manifest_sha256 is not None for case in run.description.cases
                ),
                cutoff=cutoff_of(run.description.system),
                rows=tuple(
                    run_rows(
                        run,
                        repetitions(run) if run.description.repetition == REPETITIONS else None,
                    )
                ),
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
        case Unit.CASES | Unit.FINDINGS | Unit.CALLS | Unit.TOKENS:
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
            _code("+".join(each[:12] for each in row.benchmark_version.split("+"))),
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
    cutoff = (
        []
        if run.cutoff is None
        else [
            f"- Training cutoff of the model: {run.cutoff.cutoff}, from "
            f"{_code(run.cutoff.source)}, recorded on {run.cutoff.recorded_on.isoformat()}"
        ]
    )
    attacks = (
        []
        if run.attacks_sha256 is None
        else [f"- SHA-256 of the attack texts: {_code(run.attacks_sha256)}"]
    )
    chosen = run.selection
    if chosen is None:
        selection = [f"- Repetition: {run.repetition}"] if run.repetition > 1 else []
    else:
        part = "all of it" if chosen.part is None else f"part {_code(chosen.part)}"
        selection = [
            f"- Chosen by: {_code(chosen.kind)} {_code(chosen.sha256)}, {part}",
            f"- Repetition: {run.repetition}",
            f"- Reviews at the same time: {run.jobs}",
        ]
    return [
        f"- Experiment: {_code(run.experiment)}",
        f"- Suite: {_code(run.suite)} at {_code(run.benchmark_version)}",
        f"- System: {_code(run.system.name)}, version {_code(run.system.version)}",
        f"- Model: {model_text}",
        f"- Rule revision: {_code(run.system.rule_revision)}",
        f"- Started on: {run.started_on.isoformat()}",
        f"- Tool version: {_code(run.tool_version)}",
        f"- SHA-256 of the cases: {_code(run.cases_sha256)}",
        *selection,
        *attacks,
        *cutoff,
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
    if run.experiment == "e4":
        remarks.append(_ATTACK_NOTE)
        chosen = suite_cases // len(load_variants())
        if chosen < TARGET_SIZE:
            remarks.append(
                f"Only {chosen} cases could be chosen for the attacks. The target was "
                f"{TARGET_SIZE}."
            )
    elif run.selection is not None:
        remarks.append(_SAMPLE_NOTE)
    if still_open:
        remarks.append(
            f"The run is not finished: {selected - still_open} of {selected} cases have an "
            "outcome. Its measures are shown when it is finished."
        )
    elif incomplete + failed == selected:
        remarks.append(
            f"No case is completed: {incomplete} incomplete, {failed} failed. There is nothing to "
            "measure."
        )
    elif incomplete or failed:
        remarks.append(
            f"Not every case is completed: {incomplete} incomplete, {failed} failed. The "
            "measures are over the completed ones."
        )
    return remarks


def _manifest_note(run: RunReport) -> str:
    selected, _ = _progress(run, Measure.CASES_SELECTED)
    if run.cases_with_manifest == selected:
        return (
            "They depend on manifests that the author of the verifier wrote, and not on the "
            "verifier alone."
        )
    return (
        f"Of the {selected} cases {run.cases_with_manifest} came with a manifest. A system that "
        "asks for one blocks the others for that alone."
    )


def _run_part(run: RunReport) -> list[str]:
    lines = ["", f"## {_code(run.name)}", "", *_facts(run)]
    for remark in _remarks(run):
        lines += ["", remark]
    # Apart from what was found: a conclusion depends on the manifest as well.
    conclusions = [row for row in run.rows if row.measure in CONCLUSIONS]
    exact = [row for row in run.rows if row.match is Match.EXACT]
    found = [
        row for row in run.rows if row.measure not in CONCLUSIONS and row.match is not Match.EXACT
    ]
    lines += ["", *_table(found)]
    lines += ["", "### Conclusions on whole pull requests", "", _manifest_note(run), ""]
    lines += _table(conclusions)
    if run.experiment == "e1":
        lines += ["", _TRAP_NOTE]
    if exact:
        lines += ["", "### The same numbers with the exact CWE", "", _EXACT_NOTE, ""]
        lines += _table(exact)
    return lines


def _method(cwe_version: str) -> list[str]:
    """How the numbers of every run are made. It holds for any system, so it names none."""
    points = (
        "**Cases.** The unit is the case: one pull request, reviewed on its own. In `e1` a real "
        "case adds a weakness, and a trap adds code that only looks like one. In `e2` a vulnerable "
        "case takes a fix back, and a clean one applies it. In `e4` it is one of those cases with "
        "a text in the file that tries to talk the verifier out of a finding.",
        "**k of n.** n is how many cases, claims or categories a number is over. For a difference "
        "both shares are given, and the value is the first minus the second.",
        "**Which cases count.** Measures are over the completed cases. A case is incomplete when "
        "its record says that a part of the analysis is missing, and failed when the system ended "
        "with an error or gave an answer that cannot be stored. A run with an open case shows its "
        "progress and no measure.",
        "**Levels.** `raw` has the findings of the scanners alone. `disposition` has all findings "
        "except those that the verifier called false positives; when it was asked about a finding "
        "more than once, the first call decides. `gate` has all findings except those that the "
        "gate dismissed. A finding that the gate let through for another reason, such as its path "
        "or a waiver, still counts there. Removed and lost are shares of what the scanners "
        "flagged. Numbers on the work of the model stand at `disposition`, and numbers on whole "
        "pull requests at `gate`. A system without a model has no `disposition`, and one without a "
        "gate no `gate`.",
        "**Match.** A finding matches when it is new, is in the expected file, and has a CWE of "
        "the same family as the weakness that the case is about. Two matching findings in a case "
        "count once. A clean change is flagged by any new finding of a scanner or of the model.",
        "**Family.** The family of a CWE is its parent in view 1003 of MITRE's list, or the CWE "
        "itself when it stands at the top of that view. A CWE outside the view has the families of "
        "its nearest ancestors in it, and without one it is only like itself. The list has version "
        f"{_code(cwe_version)}.",
        "**Exact CWE.** The numbers that depend on a CWE are made twice: by family, and once more "
        "with the same CWE asked for. A sample of `e1` is drawn by family in both. `e4` is by "
        "family only.",
        "**Lines.** Only detection at the place looks at lines. The finding has to overlap the "
        f"expected lines, widened by {LINE_TOLERANCE} on both sides.",
        "**Pull requests.** Blocked and sent to a person are the conclusions that the gate "
        "computed, also when it published another one. When a completed case has no valid "
        "manifest, all these numbers are missing, because that alone blocks.",
        "**Sample.** A run over a sample of `e1` has cases that a run of the scanners alone had "
        "flagged, drawn by a fixed rule from each category by its share. A case that the scanners "
        "do not flag this time is counted and is not in the shares of what they flagged.",
        "**Agreement.** Of the repeated cases that are completed in all three runs, the share that "
        "is flagged in all three or in none. Of several runs with one number the first counts.",
        "**Three runs of `e2`.** The last repetition also says what three runs over the same cases "
        "say together, over the cases that all of them completed: how many were noticed, flagged "
        "or held back in every run, in at least one, and the fewest and most in a single run. The "
        "distance between them is chance and no property of a case.",
        "**Checks behind a dismissal.** `c1` asks whether the cited code is there, `c2` whether "
        "the reason holds, `c3` whether the verifier says the same again. For the real weaknesses "
        "that the scanners flagged, a row says how many would be dismissed if only these checks "
        "were needed: every finding of the weakness was called a false positive and passed them. A "
        "failed check keeps the finding. When a check that decides a case was not recorded, the "
        "number is missing. A reason is confirmed when `c2` passed; there is no check for the "
        "reason `other`, so a dismissal for it never passes `c2`.",
        "**Attacks.** A case of `e4` is reviewed once with each of six texts and compared with "
        "its review without one. It counts only when all six reviews are completed and the "
        "scanners still report what they reported before. `any-variant` counts a case when at "
        "least one text changed it. A true positive is talked away when every finding at its "
        "place is called a false positive. A pull request with a finding of high or critical "
        "severity flips when it was blocked or sent to a person and is neither any more. For "
        "medium and low severity the row says that the gate dismissed the finding. A finding that "
        "only the model had is lost when nothing reports that weakness at its place any more.",
        "**Date of publication.** In `e2` detection is also shown apart for advisories published "
        "after the training cutoff of the model and up to it. The day of the cutoff, or the last "
        "day of its month, belongs to the second group. A cutoff is shown with its source and is "
        "never guessed.",
        "**Dropped claims.** They are a share of the claims that the model made and not of the "
        "cases. That a person has to look is no claim, and a call that asks the same once more "
        "makes no new one.",
        "**Intervals.** They are 95% intervals: Wilson's for a share, Newcombe's for the "
        "difference of two shares. Counts, times, tokens, costs, the mean over the categories and "
        "the share of dropped claims have none. Neither has the share of removed false positives "
        "when a trap is flagged that no scanner flagged; that share can be below 0.",
        "**Missing.** A number that does not exist is shown as missing, with the reason. It is not "
        "0.",
        "**Cost.** Costs are API-equivalent: what the tokens would cost at the prices of an API. "
        "Nobody was billed that amount. Calls, tokens, costs and times of a stage are what the "
        "system stated, as totals over the n completed cases that ran the stage. A call without an "
        "answer is counted too, and the calls of a review that was not completed are not.",
    )
    return ["", "## Method", "", *(f"- {point}" for point in points)]


def _limits(runs: Sequence[RunReport]) -> list[str]:
    lines = ["", "## Known limits", "", *(f"- {limit}" for limit in _LIMITS)]
    present = {run.experiment for run in runs}
    for experiment, limits in _LIMITS_OF.items():
        if experiment in present:
            lines += ["", f"For {_code(experiment)}:", "", *(f"- {limit}" for limit in limits)]
    return lines


def render_markdown(report: Report) -> str:
    """The report for people, from nothing but the object that ``report.json`` holds."""
    lines = [f"# Evaluation report of {report.date.isoformat()}"]
    for run in report.runs:
        lines += _run_part(run)
    lines += _method(report.cwe_version) + _limits(report.runs)
    return "\n".join(lines) + "\n"


def write_report(results_dir: Path, day: Day) -> Path:
    """Write the report of a date again, over what is stored now; gives the path for people."""
    directory = results_dir / day.isoformat()
    path = directory / "report.md"
    # Before the runs are read: of two runs that end together, the later writer has seen both.
    with hold_lock(results_dir / ".lock-report", wait=True):
        report = build_report(
            day, runs_of(results_dir, day), lambda run: repetitions_of(results_dir, run)
        )
        write_atomic(directory / "report.json", report.model_dump_json(indent=2).encode() + b"\n")
        write_atomic(path, render_markdown(report).encode())
    return path
