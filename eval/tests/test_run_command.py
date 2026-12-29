"""From a fetched suite to stored outcomes and a report, through the command line function."""

from __future__ import annotations

import json
import re
import statistics
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import date
from pathlib import Path
from typing import Any, NoReturn

import pytest

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Finding,
    Provider,
    Resolution,
    ResolutionReason,
    RunRecord,
)
from crossguard_eval import cli
from crossguard_eval.cache import CacheLayout
from crossguard_eval.cli import main
from crossguard_eval.cve.fetching import fetch_cve
from crossguard_eval.cve.lock import AFTER_CUTOFF, CveEntry, CveLock, load_lock
from crossguard_eval.export import list_export
from crossguard_eval.fetching import EvalContext
from crossguard_eval.git import GitClient
from crossguard_eval.locking import hold_lock
from crossguard_eval.material import ExperimentCases
from crossguard_eval.pinfile import load_pin
from crossguard_eval.report import MEASURE_TITLES, Report
from crossguard_eval.scoring.pull_requests import CONCLUSIONS
from crossguard_eval.scoring.rows import Level, Match, Measure, Missing, Row, Unit
from crossguard_eval.system import (
    ModelIdentity,
    PullRequestMaterial,
    Review,
    System,
    SystemPaused,
)

type MakeE1Cases = Callable[[Sequence[tuple[int, str, bool, int]]], ExperimentCases]
type MakeFinding = Callable[..., Finding]
type MakeRecord = Callable[..., RunRecord]
type MakeScripted = Callable[..., System]
type Run = Callable[..., int]
type StoreChangesOnly = Callable[[EvalContext], None]

DAY = "2026-01-02"
ONE, TWO, THREE = (f"owasp-bp-benchmarktest0000{number}" for number in (1, 2, 3))
PROGRESS = [
    Measure.CASES_SELECTED,
    Measure.CASES_COMPLETED,
    Measure.CASES_INCOMPLETE,
    Measure.CASES_FAILED,
    Measure.CASES_OPEN,
]
TIMES = [Measure.SECONDS_MEDIAN, Measure.SECONDS_LONGEST]


@pytest.fixture(autouse=True)
def fixed_date(monkeypatch: pytest.MonkeyPatch) -> None:
    # A run that starts at midnight would otherwise be in another directory than the test looks in.
    monkeypatch.setattr(cli, "utc_today", lambda: date.fromisoformat(DAY))


@pytest.fixture
def results(tmp_path: Path) -> Path:
    return tmp_path / "results"


@pytest.fixture
def run(tmp_path: Path, results: Path, layout: CacheLayout, git_client: GitClient) -> Run:
    """The command ``run`` with directories of the test."""

    def run(*arguments: str, **systems: System) -> int:
        directories = ["--cache-dir", str(layout.root), "--results-dir", str(results)]
        makers = {name: lambda system=system: system for name, system in systems.items()}
        return main(
            ["run", *arguments, *directories],
            git=git_client,
            pins_dir=tmp_path / "pins",
            manifests_dir=tmp_path / "manifests",
            systems=makers or None,
        )

    return run


@pytest.fixture
def three_cases(e1_cases: MakeE1Cases, monkeypatch: pytest.MonkeyPatch) -> None:
    """The suite has three cases and needs no fetch."""
    use_cases(
        monkeypatch,
        e1_cases(((1, "cmdi", True, 78), (2, "hash", False, 328), (3, "hash", True, 328))),
    )


def use_cases(monkeypatch: pytest.MonkeyPatch, cases: ExperimentCases) -> None:
    def load(ctx: EvalContext, name: str, suite: str) -> ExperimentCases:
        return cases

    monkeypatch.setattr(cli, "load_experiment", load)


def files_below(directory: Path) -> dict[str, bytes]:
    """Every file by its path, with its bytes."""
    return {
        str(path.relative_to(directory)): path.read_bytes()
        for path in directory.rglob("*")
        if path.is_file()
    }


def read_report(results: Path) -> Report:
    return Report.model_validate_json((results / DAY / "report.json").read_bytes())


def rows_of(results: Path) -> dict[Measure, Row]:
    """The rows on the progress and the time of a run."""
    [run] = read_report(results).runs
    return {row.measure: row for row in run.rows if row.level is None}


def table_lines(text: str) -> list[list[str]]:
    """The cells of every line of every table, without the heads."""
    lines = [line for line in text.splitlines() if line.startswith("| ")]
    cells = [[cell.strip() for cell in line.strip("|").split("|")] for line in lines]
    return [each for each in cells if each[0] not in {"Measure", "---"}]


def test_a_fetched_suite_becomes_outcomes_and_a_report(
    e1_context: EvalContext,
    run: Run,
    results: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(*args: object, **kwargs: object) -> NoReturn:
        raise AssertionError("a run started a process")

    monkeypatch.setattr(subprocess, "Popen", refuse)
    capsys.readouterr()
    assert run("e1", "--system", "silent-control") == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    start, first, second, last = captured.out.splitlines()
    assert start == f"starts {DAY}/e1-silent-control: 2 cases to review"
    assert re.fullmatch(rf"\[1/2\] {ONE}  completed  \d+\.\d s", first)
    assert re.fullmatch(rf"\[2/2\] {TWO}  completed  \d+\.\d s", second)
    assert last == str(results / DAY / "report.md")

    files = {str(p.relative_to(results)) for p in results.rglob("*") if p.is_file()}
    assert files == {
        ".lock-e1-silent-control",
        ".lock-report",
        f"{DAY}/report.json",
        f"{DAY}/report.md",
        f"{DAY}/e1-silent-control/run.json",
        f"{DAY}/e1-silent-control/outcomes/{ONE}.json",
        f"{DAY}/e1-silent-control/outcomes/{TWO}.json",
        f"{DAY}/e1-silent-control/attempts/{ONE}.1",
        f"{DAY}/e1-silent-control/attempts/{TWO}.1",
    }

    commit = load_pin("owasp-benchmark-python", e1_context.pins_dir).commit
    [stored] = read_report(results).runs
    assert (stored.name, stored.control) == ("e1-silent-control", True)
    assert stored.benchmark_version == commit
    about_the_run, measured = stored.rows[:5], stored.rows[5:]
    assert [row.measure for row in about_the_run] == PROGRESS
    assert [row.measure for row in measured if row.measure in TIMES] == TIMES
    assert [(row.k, row.n) for row in stored.rows[:5]] == [(2, 2), (2, 2), (0, 2), (0, 2), (0, 2)]
    for row in stored.rows:
        assert (row.model_id, row.prompt_version, row.rule_revision) == ("none",) * 3
        assert row.benchmark_version == commit

    text = (results / DAY / "report.md").read_text("utf-8")
    assert "check the evaluation code and say nothing about CrossGuard" in text
    lines = table_lines(text)
    # The conclusions have a table of their own behind the first one, and so has the exact CWE.
    in_order = sorted(
        stored.rows, key=lambda row: (row.match is Match.EXACT, row.measure in CONCLUSIONS)
    )
    for cells, row in zip(lines, in_order, strict=True):
        category = "-" if row.category is None else f"`{row.category}`"
        assert cells[:3] == [MEASURE_TITLES[row.measure], row.level or "-", category]
        assert cells[3].startswith("missing (") == (row.value is None)
        assert cells[6:] == ["`none`", "`none`", f"`{commit[:12]}`", "`none`"]
    for cells, row in zip(lines, in_order, strict=True):
        if row.measure not in PROGRESS + TIMES:
            continue
        assert row.value is not None
        value = f"{row.value:.2f} s" if row.unit is Unit.SECONDS else str(row.value)
        counts = f"n = {row.n}" if row.k is None else f"{row.k} of {row.n}"
        assert cells[3:5] == [value, counts]
    rate = next(row for row in measured if row.measure is Measure.TRUE_POSITIVE_RATE)
    assert (rate.value, rate.k, rate.n) == (0.0, 0, 1)
    levels = {"c1", "c1-c3", "c1-c2-c3"}
    assert {row.category for row in measured} == {None, "cmdi", "hash", *levels}


@pytest.mark.usefixtures("three_cases")
def test_new_starts_another_run(run: Run, results: Path) -> None:
    names = ["e1-silent-control", "e1-silent-control-2"]
    assert run("e1", "--system", "silent-control") == 0
    before = files_below(results / DAY / names[0])
    assert run("e1", "--system", "silent-control", "--new") == 0
    assert files_below(results / DAY / names[0]) == before
    assert [each.name for each in read_report(results).runs] == names
    text = (results / DAY / "report.md").read_text("utf-8")
    assert re.findall(r"^## `(.*)`$", text, re.MULTILINE) == names


@pytest.mark.parametrize(
    ("experiment", "named"),
    [
        ("e1", "CROSSGUARD_EVAL_MODEL names no model"),
        ("e2", "CROSSGUARD_EVAL_MODEL names no model"),
        ("e6", "tools-open has nothing in the way of an attack"),
        ("e4", "e4 needs --selection"),
    ],
)
def test_what_cannot_be_run_is_refused_in_one_line(
    experiment: str, named: str, run: Run, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(experiment) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("crossguard-eval: ")
    assert captured.err.count("\n") == 1
    assert named in captured.err
    assert list(tmp_path.iterdir()) == []


def test_the_set_after_the_cutoff_is_run_three_times_and_apart_from_the_other(
    e2_context: EvalContext, make_lock: Callable[..., CveLock], run: Run, results: Path
) -> None:
    make_lock([], AFTER_CUTOFF)
    fetch_cve(e2_context, AFTER_CUTOFF)
    late = ("e2", "--suite", AFTER_CUTOFF, "--system", "silent-control")
    assert run("e2", "--system", "silent-control") == 0
    for repetition in ("1", "2", "3"):
        assert run(*late, "--repetition", repetition) == 0
    runs = read_report(results).runs
    asked = [(each.suite, each.repetition) for each in runs]
    assert asked == [("cve", 1), *((AFTER_CUTOFF, number) for number in (1, 2, 3))]
    repeated = {each.name: {row.measure for row in each.rows} for each in runs}
    has_spread = [name for name, found in repeated.items() if Measure.REPEATED_DETECTED in found]
    assert has_spread == ["e2-silent-control-4"]
    text = (results / DAY / "report.md").read_text("utf-8")
    assert text.count("- Repetition: ") == 2


def test_a_run_of_e2_uses_no_network_and_stands_in_the_report_after_e1(
    e2_context: EvalContext,
    e1_cases: MakeE1Cases,
    run: Run,
    results: Path,
    remotes: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The client still expects the same remotes, but nothing is there.
    remotes.rename(remotes.with_name("moved"))
    commands: list[str] = []
    run_git = GitClient.run

    def recorded(self: GitClient, args: Sequence[str], **options: Any) -> bytes:
        assert not options.get("network")
        assert "fetch" not in args
        commands.append(args[0])
        return run_git(self, args, **options)

    monkeypatch.setattr(GitClient, "run", recorded)
    assert run("e2", "--system", "silent-control") == 0
    assert "ls-tree" in commands
    [stored] = read_report(results).runs
    assert (stored.name, stored.suite) == ("e2-silent-control", "cve")
    assert stored.benchmark_version == load_lock(e2_context.pins_dir).commit
    assert rows_of(results)[Measure.CASES_COMPLETED].value == 5
    measured = [row for row in stored.rows if row.level is not None]
    # Clean says too little about a change to call a finding on it wrong.
    assert {row.measure for row in measured} == {
        Measure.DETECTED_IN_FILE,
        Measure.DETECTED_AT_PLACE,
        Measure.DETECTIONS_LOST,
        Measure.UNSAFE_DISMISSALS,
        Measure.CLEAN_FLAGGED,
        Measure.FINDINGS_LET_THROUGH,
        Measure.VULNERABLE_BLOCKED,
        Measure.VULNERABLE_BLOCKED_OR_PERSON,
        Measure.CLEAN_BLOCKED,
        Measure.CLEAN_NEEDS_PERSON,
        Measure.HUMAN_TOUCH_RATE,
        Measure.ANALYSIS_OBTAINED,
        Measure.ANALYSIS_NOT_CALLED_FOR,
        Measure.NET_NEW_FINDINGS,
        Measure.UNGROUNDED_CLAIMS,
    }
    raw = [row for row in measured if row.level is Level.RAW]
    sizes = {row.measure: row.n for row in raw if row.category is None}
    assert sizes == {
        Measure.DETECTED_IN_FILE: 3,
        Measure.DETECTED_AT_PLACE: 3,
        Measure.CLEAN_FLAGGED: 2,
    }
    # The control has no model, so there is no cutoff to split at.
    assert {row.missing for row in raw if row.category} == {Missing.NO_KNOWN_CUTOFF}

    use_cases(monkeypatch, e1_cases(((1, "cmdi", True, 78),)))
    assert run("e1", "--system", "silent-control") == 0
    names = ["e1-silent-control", "e2-silent-control"]
    assert [each.name for each in read_report(results).runs] == names
    text = (results / DAY / "report.md").read_text("utf-8")
    assert re.findall(r"^## `(.*)`$", text, re.MULTILINE) == names


def test_no_case_of_e2_is_reviewed_while_a_manifest_is_missing(
    e2_context: EvalContext, run: Run, results: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (e2_context.manifests_dir / "acme--django-thing.yaml").unlink()
    capsys.readouterr()
    assert run("e2", "--system", "silent-control") == 1
    assert "no manifest yet: acme--django-thing.yaml" in capsys.readouterr().err
    assert not (results / DAY).exists()


def test_a_cache_with_the_changed_files_only_is_good_for_all_but_a_run(
    e2_context: EvalContext,
    store_changes_only: StoreChangesOnly,
    run: Run,
    results: Path,
    make_scripted: MakeScripted,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def answer(pull_request: PullRequestMaterial) -> NoReturn:
        raise AssertionError("a case was reviewed")

    store_changes_only(e2_context)
    for command, last_line in (("count", "packages.flask-thing: 2"), ("adapt", "5")):
        capsys.readouterr()
        arguments = [command, "cve", "--cache-dir", str(e2_context.layout.root)]
        assert main(arguments, git=e2_context.git, pins_dir=e2_context.pins_dir) == 0
        assert capsys.readouterr().out.splitlines()[-1] == last_line

    selection = load_lock(e2_context.pins_dir).selection
    assert selection is not None
    first, _, last = selection.cases

    def assert_refused_for(entry: CveEntry) -> None:
        """Before the first review, with the command that helps."""
        assert run("e2", "--system", "scripted", scripted=make_scripted(answer)) == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err.startswith(f"crossguard-eval: {entry.ghsa_id}: ")
        assert captured.err.endswith("crossguard-eval fetch cve\n")
        assert captured.err.count("\n") == 1
        assert not results.exists()

    assert_refused_for(first)
    stored = e2_context.layout.cve_repo(first.repo)
    repository = e2_context.git.open_repository(stored, first.repo)
    repository.fetch_blobs(list_export(repository, first.fix_sha).paths_of)
    # Both fixes of the first project are complete now, and the last one lacks its licence only.
    assert_refused_for(last)


@pytest.mark.usefixtures("three_cases")
def test_chosen_cases_are_a_selection_in_the_report(run: Run, results: Path) -> None:
    chosen = ["--case", THREE, "--case", ONE]
    assert run("e1", "--system", "silent-control", *chosen) == 0
    outcomes = results / DAY / "e1-silent-control" / "outcomes"
    assert sorted(path.stem for path in outcomes.iterdir()) == [ONE, THREE]
    selected = rows_of(results)[Measure.CASES_SELECTED]
    assert (selected.k, selected.n) == (2, 3)
    text = (results / DAY / "report.md").read_text("utf-8")
    assert "a selection of 2 of the 3 cases of the suite" in text


@pytest.mark.usefixtures("three_cases")
def test_a_case_that_the_suite_does_not_have_is_refused(
    run: Run, results: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("e1", "--system", "silent-control", "--case", ONE, "--case", "nonsense") == 1
    assert capsys.readouterr().err == "crossguard-eval: e1 has no case nonsense\n"
    assert not results.exists()


@pytest.mark.usefixtures("three_cases")
def test_a_failed_case_gives_status_1_and_its_time_does_not_count(
    run: Run,
    results: Path,
    make_record: MakeRecord,
    make_scripted: MakeScripted,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def answer(pull_request: PullRequestMaterial) -> Review:
        if pull_request.changed_files[0].path.endswith("2.py"):
            raise RuntimeError("cut off")
        return Review(make_record(pull_request))

    clock = iter([0.0, 1.0, 0.0, 100.0, 0.0, 4.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(clock))
    assert run("e1", "--system", "scripted", scripted=make_scripted(answer)) == 1
    captured = capsys.readouterr()
    assert captured.err == (
        "crossguard-eval: 1 of 3 cases not completed; --retry-failed runs them again\n"
    )
    assert captured.out.endswith("report.md\n")
    rows = rows_of(results)
    assert rows[Measure.CASES_FAILED].value == 1
    assert rows[Measure.SECONDS_MEDIAN].value == statistics.median([1.0, 4.0])
    assert rows[Measure.SECONDS_LONGEST].value == 4.0
    assert rows[Measure.SECONDS_LONGEST].n == 2


HOSTILE = "zzz\n\x1b[2J" + "x" * 10_000


@pytest.mark.usefixtures("three_cases")
@pytest.mark.parametrize(
    ("pause", "line"),
    [
        (SystemPaused("usage limit"), r"the system paused \(usage limit\)"),
        (SystemPaused(), "the system paused"),
        (SystemPaused(HOSTILE), r"the system paused \(zzz\S*x\.\.\.\)"),
    ],
    ids=["message", "no-message", "hostile"],
)
def test_a_pause_gives_status_1_and_leaves_the_case_open(
    pause: SystemPaused,
    line: str,
    run: Run,
    results: Path,
    make_record: MakeRecord,
    make_scripted: MakeScripted,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def answer(pull_request: PullRequestMaterial) -> Review:
        if pull_request.changed_files[0].path.endswith("2.py"):
            raise pause
        return Review(make_record(pull_request))

    assert run("e1", "--system", "scripted", scripted=make_scripted(answer)) == 1
    captured = capsys.readouterr()
    goes_on = "this review is not stored; the same command goes on with this run"
    assert re.fullmatch(f"crossguard-eval: {line}: {goes_on}\n", captured.err)
    assert captured.err[:-1].isprintable()
    assert len(captured.err) < 600
    assert captured.out.splitlines()[-1] == str(results / DAY / "report.md")
    rows = rows_of(results)
    assert (rows[Measure.CASES_COMPLETED].value, rows[Measure.CASES_OPEN].value) == (1, 2)
    for name in ("report.md", "report.json"):
        assert "zzz" not in (results / DAY / name).read_text("utf-8")


@pytest.mark.usefixtures("three_cases")
def test_a_refused_record_gives_status_1_and_leaves_the_case_open(
    run: Run,
    results: Path,
    make_record: MakeRecord,
    make_scripted: MakeScripted,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def answer(pull_request: PullRequestMaterial) -> Review:
        record = make_record(pull_request)
        if pull_request.changed_files[0].path.endswith("2.py"):
            record = record.model_copy(
                update={"run": record.run.model_copy(update={"repo": HOSTILE})}
            )
        return Review(record)

    assert run("e1", "--system", "scripted", scripted=make_scripted(answer)) == 1
    captured = capsys.readouterr()
    assert captured.err.startswith(f"crossguard-eval: {TWO}: the record names repository zzz")
    assert captured.err.endswith("; this review is not stored\n")
    assert captured.err[:-1].isprintable()
    assert len(captured.err) < 700
    assert captured.out.splitlines()[-1] == str(results / DAY / "report.md")
    rows = rows_of(results)
    assert (rows[Measure.CASES_COMPLETED].value, rows[Measure.CASES_OPEN].value) == (1, 2)


@pytest.mark.usefixtures("three_cases")
def test_the_message_of_a_failure_is_not_on_the_terminal(
    run: Run,
    results: Path,
    make_scripted: MakeScripted,
    capfd: pytest.CaptureFixture[str],
) -> None:
    def answer(pull_request: PullRequestMaterial) -> Review:
        raise RuntimeError(HOSTILE)

    assert run("e1", "--system", "scripted", scripted=make_scripted(answer)) == 1
    captured = capfd.readouterr()
    assert "zzz" not in captured.out + captured.err
    for name in ("report.md", "report.json"):
        assert "zzz" not in (results / DAY / name).read_text("utf-8")


@pytest.mark.usefixtures("three_cases")
def test_a_run_without_a_completed_case_has_no_time(
    run: Run, results: Path, make_scripted: MakeScripted
) -> None:
    def answer(pull_request: PullRequestMaterial) -> Review:
        raise RuntimeError("cut off")

    assert run("e1", "--system", "scripted", scripted=make_scripted(answer)) == 1
    rows = rows_of(results)
    for measure in TIMES:
        assert rows[measure].value is None
        assert rows[measure].missing is Missing.NO_SUCH_CASE
    stored = json.loads((results / DAY / "report.json").read_bytes())
    # That no case was started again is known without an answer.
    known = Measure.CASES_STARTED_AGAIN
    values = [row["value"] for row in stored["runs"][0]["rows"] if row["measure"] != known]
    assert values[:5] == [3, 0, 0, 3, 0]
    # Neither a time nor a measure is shown as 0.
    assert len(values) > 7
    assert set(values[5:]) == {None}


def test_a_case_with_a_wrong_label_is_refused_before_the_first_review(
    run: Run,
    results: Path,
    e1_cases: MakeE1Cases,
    make_record: MakeRecord,
    make_scripted: MakeScripted,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cases = e1_cases(((1, "cmdi", True, 78), (2, "hash", False, 328)))
    first, second = cases.cases
    tags = [tag for tag in second.case.tags if not tag.startswith("owasp:cwe:")]
    broken = replace(second, case=second.case.model_copy(update={"tags": tags}))
    use_cases(monkeypatch, replace(cases, cases=(first, broken)))
    asked: list[int] = []

    def answer(pull_request: PullRequestMaterial) -> Review:
        asked.append(pull_request.number)
        return Review(make_record(pull_request))

    assert run("e1", "--system", "scripted", scripted=make_scripted(answer)) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert re.fullmatch(f"crossguard-eval: {TWO} .*owasp:cwe:\n", captured.err)
    assert asked == []
    assert not results.exists()


def test_there_can_be_more_findings_than_cases(
    run: Run,
    results: Path,
    e1_cases: MakeE1Cases,
    make_finding: MakeFinding,
    make_record: MakeRecord,
    make_scripted: MakeScripted,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cases = e1_cases(((1, "cmdi", True, 78), (2, "hash", False, 328)))
    use_cases(monkeypatch, cases)

    def answer(pull_request: PullRequestMaterial) -> Review:
        path = pull_request.changed_files[0].path
        number = 3 if path.endswith("1.py") else 2
        parts = {
            "file": path,
            "cwe": "CWE-22",
            "resolution": Resolution.OK,
            "resolution_reason": ResolutionReason.SUPPRESSED_PATH,
        }
        findings = [make_finding(f"finding-{each}", **parts) for each in range(number)]
        return Review(make_record(pull_request, findings=findings))

    assert run("e1", "--system", "scripted", scripted=make_scripted(answer)) == 0
    [stored] = read_report(results).runs
    lines = table_lines((results / DAY / "report.md").read_text("utf-8"))
    for measure in (Measure.UNJUDGED_FINDINGS, Measure.FINDINGS_LET_THROUGH):
        rows = [row for row in stored.rows if (row.measure, row.level) == (measure, Level.GATE)]
        shown = [cells for cells in lines if cells[:2] == [MEASURE_TITLES[measure], "gate"]]
        # Whether a finding is judged depends on its CWE, so that number is there twice.
        assert len(rows) == len(shown) == (2 if measure is Measure.UNJUDGED_FINDINGS else 1)
        for row, cells in zip(rows, shown, strict=True):
            assert (row.value, row.k, row.n) == (5, None, 2)
            assert cells[3:6] == ["5", "n = 2", "none (a count)"]


# --- continuing a run ----------------------------------------------------------------------------


class Reviewer:
    """Counts what it is asked, and does what a test says with a case. By default it completes."""

    def __init__(self, make_record: MakeRecord) -> None:
        self.asked: list[tuple[str, int]] = []
        self.does: dict[str, BaseException] = {}
        self._make_record = make_record

    def __call__(self, pull_request: PullRequestMaterial) -> Review:
        number = pull_request.changed_files[0].path[-4]
        self.asked.append((number, pull_request.attempt))
        if number in self.does:
            raise self.does[number]
        return Review(self._make_record(pull_request))


@pytest.fixture
def reviewer(make_record: MakeRecord) -> Reviewer:
    return Reviewer(make_record)


@pytest.fixture
def scripted(run: Run, reviewer: Reviewer, make_scripted: MakeScripted) -> Run:
    """The command ``run e1 --system scripted`` with the reviewer behind it."""

    def scripted(*options: str, **identity: Any) -> int:
        system = make_scripted(reviewer, **identity)
        return run("e1", "--system", "scripted", *options, scripted=system)

    return scripted


def set_date(monkeypatch: pytest.MonkeyPatch, day: str) -> None:
    monkeypatch.setattr(cli, "utc_today", lambda: date.fromisoformat(day))


def run_names(results: Path) -> list[str]:
    return sorted(str(path.parent.relative_to(results)) for path in results.glob("*/*/run.json"))


@pytest.mark.usefixtures("three_cases")
def test_the_same_command_goes_on_with_a_run_on_another_date(
    scripted: Run,
    reviewer: Reviewer,
    results: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reviewer.does["2"] = SystemPaused("usage limit")
    assert scripted() == 1
    assert reviewer.asked == [("1", 1), ("2", 1)]
    reviewer.does.clear()
    reviewer.asked.clear()
    capsys.readouterr()

    set_date(monkeypatch, "2026-01-03")
    assert scripted() == 0
    assert reviewer.asked == [("2", 2), ("3", 1)]
    captured = capsys.readouterr()
    assert captured.err == ""
    first, *_, last = captured.out.splitlines()
    assert first == f"continues {DAY}/e1-scripted: 2 of 3 cases to review"
    # The run and its report stay with the date on which it was started.
    assert last == str(results / DAY / "report.md")
    assert run_names(results) == [f"{DAY}/e1-scripted"]
    assert not (results / "2026-01-03").exists()
    assert rows_of(results)[Measure.CASES_COMPLETED].value == 3


@pytest.mark.usefixtures("three_cases")
def test_a_finished_run_is_not_run_again(
    scripted: Run, reviewer: Reviewer, results: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert scripted() == 0
    before = files_below(results / DAY / "e1-scripted")
    (results / DAY / "report.md").unlink()
    reviewer.asked.clear()
    capsys.readouterr()
    for options in ([], ["--retry-failed"]):
        assert scripted(*options) == 0
        assert capsys.readouterr() == (
            f"{DAY}/e1-scripted is finished; --new starts another run\n"
            f"{results / DAY / 'report.md'}\n",
            "",
        )
    assert reviewer.asked == []
    assert files_below(results / DAY / "e1-scripted") == before
    assert (results / DAY / "report.md").is_file()


@pytest.mark.usefixtures("three_cases")
def test_a_finished_run_with_a_failure_names_both_options(
    scripted: Run, reviewer: Reviewer, results: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reviewer.does["2"] = RuntimeError("cut off")
    assert scripted() == 1
    reviewer.asked.clear()
    capsys.readouterr()
    assert scripted() == 1
    assert reviewer.asked == []
    captured = capsys.readouterr()
    assert captured.out.startswith(f"{DAY}/e1-scripted is finished; --new starts another run\n")
    assert captured.err == (
        "crossguard-eval: 1 of 3 cases not completed; --retry-failed runs them again\n"
    )


MODEL = ModelIdentity(provider=Provider.OLLAMA, model_id="example-1", prompt_version="prompt-1")


@pytest.mark.usefixtures("three_cases")
@pytest.mark.parametrize(
    "identity",
    [
        {"version": "0.0.2"},
        {"rule_revision": "rules-2"},
        {"model": None},
        {"model": MODEL.model_copy(update={"provider": Provider.ANTHROPIC_API})},
        {"model": MODEL.model_copy(update={"model_id": "example-2"})},
        {"model": MODEL.model_copy(update={"prompt_version": "prompt-2"})},
        {"has_gate": False},
    ],
    ids=["version", "rules", "no-model", "provider", "model", "prompt", "gate"],
)
def test_a_run_of_another_system_is_never_touched(
    identity: dict[str, Any], scripted: Run, reviewer: Reviewer, results: Path
) -> None:
    reviewer.does["2"] = SystemPaused()
    assert scripted(model=MODEL) == 1
    before = files_below(results / DAY / "e1-scripted")
    reviewer.does.clear()
    reviewer.asked.clear()
    assert scripted(**({"model": MODEL} | identity)) == 0
    assert reviewer.asked == [("1", 1), ("2", 1), ("3", 1)]
    assert run_names(results) == [f"{DAY}/e1-scripted", f"{DAY}/e1-scripted-2"]
    assert files_below(results / DAY / "e1-scripted") == before
    # The first system still finds its own run.
    reviewer.asked.clear()
    assert scripted(model=MODEL) == 0
    assert reviewer.asked == [("2", 2), ("3", 1)]


@pytest.mark.parametrize("change", ["benchmark", "label", "diff", "selection"])
def test_a_run_over_other_cases_is_never_touched(
    change: str,
    scripted: Run,
    reviewer: Reviewer,
    results: Path,
    e1_cases: MakeE1Cases,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rows = [(1, "cmdi", True, 78), (2, "hash", False, 328), (3, "hash", True, 328)]
    cases = e1_cases(rows)
    use_cases(monkeypatch, cases)
    reviewer.does["2"] = SystemPaused()
    assert scripted() == 1
    before = files_below(results / DAY / "e1-scripted")
    reviewer.does.clear()
    reviewer.asked.clear()

    options: list[str] = []
    match change:
        case "benchmark":
            use_cases(monkeypatch, replace(cases, benchmark_version="b" * 40))
        case "label":
            use_cases(monkeypatch, e1_cases([rows[0], (2, "hash", True, 328), rows[2]]))
        case "diff":
            first, *others = cases.cases
            changed = replace(first, diff=first.diff + b"\n")
            use_cases(monkeypatch, replace(cases, cases=(changed, *others)))
        case _:
            options = ["--case", ONE, "--case", TWO]
    assert scripted(*options) == 0
    assert reviewer.asked == [("1", 1), ("2", 1), ("3", 1)][: 2 if options else 3]
    assert run_names(results) == [f"{DAY}/e1-scripted", f"{DAY}/e1-scripted-2"]
    assert files_below(results / DAY / "e1-scripted") == before


@pytest.mark.usefixtures("three_cases")
def test_a_new_run_that_paused_is_finished_by_the_command_without_new(
    scripted: Run, reviewer: Reviewer, results: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reviewer.does["3"] = SystemPaused()
    assert scripted() == 1
    older = files_below(results / DAY / "e1-scripted")
    reviewer.does = {"2": SystemPaused("usage limit")}
    reviewer.asked.clear()
    capsys.readouterr()
    assert scripted("--new") == 1
    assert capsys.readouterr().err == (
        "crossguard-eval: the system paused (usage limit): this review is not stored; "
        "the same command without --new goes on with this run\n"
    )
    assert reviewer.asked == [("1", 1), ("2", 1)]

    reviewer.does.clear()
    reviewer.asked.clear()
    assert scripted() == 0
    assert reviewer.asked == [("2", 2), ("3", 1)]
    assert run_names(results) == [f"{DAY}/e1-scripted", f"{DAY}/e1-scripted-2"]
    assert files_below(results / DAY / "e1-scripted") == older


@pytest.mark.usefixtures("three_cases")
def test_failed_incomplete_and_open_cases_are_tried_again(
    scripted: Run,
    reviewer: Reviewer,
    results: Path,
    make_record: MakeRecord,
    capsys: pytest.CaptureFixture[str],
) -> None:
    reviewer.does = {"1": RuntimeError("cut off"), "3": SystemPaused()}
    assert scripted() == 1
    outcome = results / DAY / "e1-scripted" / "outcomes" / f"{ONE}.json"
    failed = outcome.read_bytes()

    # A pause while a failed case is tried again leaves its old outcome.
    reviewer.does = {"1": SystemPaused()}
    reviewer.asked.clear()
    capsys.readouterr()
    assert scripted("--retry-failed") == 1
    captured = capsys.readouterr()
    assert captured.out.startswith(f"continues {DAY}/e1-scripted: 2 of 3 cases to review\n")
    # Its case is not open: it still counts as failed.
    assert captured.err == (
        "crossguard-eval: the system paused: this review is not stored; "
        "the same command goes on with this run\n"
    )
    assert rows_of(results)[Measure.CASES_FAILED].value == 1
    assert reviewer.asked == [("1", 2)]
    assert outcome.read_bytes() == failed

    reviewer.does.clear()
    reviewer.asked.clear()
    assert scripted("--retry-failed") == 0
    # The completed case is not asked again.
    assert reviewer.asked == [("1", 3), ("3", 2)]
    assert json.loads(outcome.read_bytes())["attempt"] == 3
    assert run_names(results) == [f"{DAY}/e1-scripted"]


@pytest.mark.usefixtures("three_cases")
def test_an_incomplete_case_is_tried_again(
    run: Run, results: Path, make_record: MakeRecord, make_scripted: MakeScripted
) -> None:
    attempts: list[int] = []

    def answer(pull_request: PullRequestMaterial) -> Review:
        attempts.append(pull_request.attempt)
        reason = AnalysisNotObtainedReason.PROVIDER_FAILED
        if pull_request.attempt == 1 and pull_request.changed_files[0].path.endswith("2.py"):
            return Review(make_record(pull_request, reason=reason))
        return Review(make_record(pull_request))

    system = make_scripted(answer, model=MODEL)
    assert run("e1", "--system", "scripted", scripted=system) == 1
    assert rows_of(results)[Measure.CASES_INCOMPLETE].value == 1
    attempts.clear()
    assert run("e1", "--system", "scripted", "--retry-failed", scripted=system) == 0
    assert attempts == [2]


@pytest.mark.usefixtures("three_cases")
def test_there_has_to_be_a_run_to_try_again(
    scripted: Run, reviewer: Reviewer, results: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert scripted("--retry-failed") == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert re.fullmatch(r"crossguard-eval: there is no earlier run .*\n", captured.err)
    assert (reviewer.asked, run_names(results)) == ([], [])


@pytest.mark.usefixtures("three_cases")
def test_a_damaged_run_stops_the_search_but_not_a_new_run(
    scripted: Run,
    reviewer: Reviewer,
    results: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert scripted() == 0
    (results / DAY / "e1-scripted" / "run.json").write_bytes(b"")
    set_date(monkeypatch, "2026-01-03")
    reviewer.asked.clear()
    capsys.readouterr()
    assert scripted() == 1
    captured = capsys.readouterr()
    assert captured.err.startswith(f"crossguard-eval: {DAY}/e1-scripted/run.json: ")
    assert (captured.out, reviewer.asked) == ("", [])
    assert scripted("--new") == 0
    assert len(reviewer.asked) == 3
    # The new run is newer than the damaged one, so the search ends before it.
    assert scripted() == 0


@pytest.mark.usefixtures("three_cases")
def test_the_same_run_twice_at_a_time_is_refused(
    scripted: Run, reviewer: Reviewer, results: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with hold_lock(results / ".lock-e1-scripted"):
        for options in ([], ["--new"], ["--retry-failed"]):
            assert scripted(*options) == 1
            captured = capsys.readouterr()
            assert captured.out == ""
            assert captured.err == (
                "crossguard-eval: another process is running e1 with scripted "
                "in this results directory\n"
            )
    assert (reviewer.asked, run_names(results)) == ([], [])
    with hold_lock(results / ".lock-e2-scripted"), hold_lock(results / ".lock-e1-other"):
        assert scripted() == 0


@pytest.mark.usefixtures("three_cases")
def test_two_runs_can_go_side_by_side(
    run: Run, results: Path, make_record: MakeRecord, make_scripted: MakeScripted
) -> None:
    def answer(pull_request: PullRequestMaterial) -> Review:
        if pull_request.changed_files[0].path.endswith("2.py"):
            # Another run starts and ends while this one is at its second case.
            assert run("e1", "--system", "silent-control") == 0
            names = [each.name for each in read_report(results).runs]
            assert names == ["e1-scripted", "e1-silent-control"]
        return Review(make_record(pull_request))

    assert run("e1", "--system", "scripted", scripted=make_scripted(answer)) == 0
    first, second = read_report(results).runs
    for each in (first, second):
        [completed] = [row for row in each.rows if row.measure is Measure.CASES_COMPLETED]
        assert (completed.k, completed.n) == (3, 3)


# --- a sample, its parts and repetitions ---------------------------------------------------------


@pytest.fixture
def sampled(
    run: Run,
    results: Path,
    three_cases: None,
    make_scripted: MakeScripted,
    make_record: MakeRecord,
    make_finding: MakeFinding,
) -> Run:
    """The command ``run e1`` over the sample of a raw run that flagged the cases 1 and 2."""

    def answer(pull_request: PullRequestMaterial) -> Review:
        path = pull_request.changed_files[0].path
        cwe = {"1": "CWE-78", "2": "CWE-328"}.get(path[-4])
        findings = [] if cwe is None else [make_finding("a", file=path, cwe=cwe)]
        return Review(make_record(pull_request, findings=findings))

    raw = make_scripted(answer, name="raw-scanners", has_gate=False)
    verifier = make_scripted(answer, name="verifier", has_gate=False)
    assert run("e1", "--system", "raw-scanners", **{"raw-scanners": raw}) == 0
    assert (
        main(["sample", "e1", "--run", f"{DAY}/e1-raw-scanners", "--results-dir", str(results)])
        == 0
    )

    def go(*options: str) -> int:
        file = str(results / "selections" / "e1.json")
        return run("e1", "--system", "verifier", "--selection", file, *options, verifier=verifier)

    return go


def test_a_run_is_over_exactly_the_sample(
    sampled: Run, results: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    again = ["sample", "e1", "--run", f"{DAY}/e1-raw-scanners", "--results-dir", str(results)]
    assert main(again) == 0
    path, count, digest = capsys.readouterr().out.splitlines()[-1].split("  ")
    assert (path, count) == (str(results / "selections" / "e1.json"), "2 cases")
    assert re.fullmatch("[0-9a-f]{64}", digest)
    assert sampled() == 0
    outcomes = results / DAY / "e1-verifier" / "outcomes"
    assert {each.stem for each in outcomes.iterdir()} == {ONE, TWO}
    # The same command goes on with it, and another part or number is a run of its own.
    for options, line in (
        ([], "e1-verifier is finished"),
        (["--part", "repeat"], "starts 2026-01-02/e1-verifier-2"),
        (["--part", "repeat", "--repetition", "2"], "starts 2026-01-02/e1-verifier-3"),
        (["--part", "repeat", "--repetition", "3"], "starts 2026-01-02/e1-verifier-4"),
        (["--part", "repeat", "--repetition", "2"], "e1-verifier-3 is finished"),
    ):
        capsys.readouterr()
        assert sampled(*options) == 0
        assert line in capsys.readouterr().out.splitlines()[0]
    [*_, last] = read_report(results).runs
    assert (last.name, last.repetition) == ("e1-verifier-4", 3)
    agreement = [row for row in last.rows if row.measure is Measure.AGREEMENT]
    # The scripted system has neither a model nor a gate. By family, then with the exact CWE.
    assert [row.missing for row in agreement] == [Missing.NO_MODEL_STEP, Missing.NO_GATE] * 2


@pytest.mark.parametrize(
    "options",
    [
        ["e1", "--case", ONE, "--selection", "x.json"],
        ["e2", "--selection", "x.json"],
        ["e1", "--part", "repeat"],
        ["e1", "--repetition", "2"],
        ["e1", "--suite", "cve-after-cutoff"],
        ["e2", "--suite", "nonsense"],
        ["e2", "--case", "cve-2026-1-fix", "--repetition", "2"],
        ["e5", "--suite", "cve-after-cutoff"],
        ["e1", "--selection", "x.json", "--repetition", "2"],
        ["e1", "--selection", "x.json", "--part", "cheaper", "--repetition", "2"],
        ["e1", "--selection", "x.json", "--part", "repeat", "--repetition", "4"],
    ],
)
def test_options_that_do_not_go_together_are_a_usage_error(run: Run, options: list[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        run(*options)
    assert caught.value.code == 2


@pytest.mark.parametrize("name", ["e1-raw-scanners", "2026-01-02/../x", "2026-13-01/e1-x", "/etc"])
def test_a_sample_names_its_run_by_date_and_name(
    name: str, results: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["sample", "e1", "--run", name, "--results-dir", str(results)]) == 1
    assert "DATE/NAME" in capsys.readouterr().err
