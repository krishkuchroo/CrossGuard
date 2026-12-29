"""The command that writes a report again, and answers of a system that must not get into one."""

from __future__ import annotations

import subprocess
from collections.abc import Callable, Mapping, Sequence
from datetime import date
from pathlib import Path
from typing import Any, Final, NoReturn, cast

import pytest

from crossguard_contracts import (
    DecisionRecord,
    Finding,
    FindingClass,
    ReviewCommandKind,
    RunRecord,
    ScaAdvisory,
    VerdictEnvelope,
    Waiver,
)
from crossguard_eval import cli
from crossguard_eval.cache import CacheLayout
from crossguard_eval.cli import main
from crossguard_eval.git import GitClient
from crossguard_eval.material import ExperimentCases
from crossguard_eval.report import Report
from crossguard_eval.scoring.rows import Measure
from crossguard_eval.system import (
    ModelIdentity,
    PullRequestMaterial,
    Review,
    System,
    SystemPaused,
)
from crossguard_testkit import examples

type MakeE1Cases = Callable[[Sequence[tuple[int, str, bool, int]]], ExperimentCases]
type MakeRecord = Callable[..., RunRecord]
type MakeScripted = Callable[..., System]
type Run = Callable[..., int]

DAY, LATER = "2026-01-09", "2026-01-10"
ONE, TWO, THREE = (f"owasp-bp-benchmarktest0000{number}" for number in (1, 2, 3))


@pytest.fixture
def results(tmp_path: Path) -> Path:
    return tmp_path / "results"


@pytest.fixture
def run(
    results: Path,
    layout: CacheLayout,
    git_client: GitClient,
    e1_cases: MakeE1Cases,
    monkeypatch: pytest.MonkeyPatch,
) -> Run:
    """The command ``run e1`` over three cases that need no fetch."""
    cases = e1_cases(((1, "cmdi", True, 78), (2, "hash", False, 328), (3, "hash", True, 328)))

    def load(ctx: object, name: str, suite: str) -> ExperimentCases:
        return cases

    monkeypatch.setattr(cli, "load_experiment", load)

    def run(*options: str, day: str = DAY, system: System | None = None) -> int:
        monkeypatch.setattr(cli, "utc_today", lambda: date.fromisoformat(day))
        name = "silent-control" if system is None else system.identity.name
        directories = ["--cache-dir", str(layout.root), "--results-dir", str(results)]
        return main(
            ["run", "e1", "--system", name, *options, *directories],
            git=git_client,
            systems=None if system is None else {name: lambda: system},
        )

    return run


def report(results: Path, *options: str) -> int:
    return main(["report", "--results-dir", str(results), *options])


def report_files(results: Path, day: str) -> dict[str, bytes]:
    return {name: (results / day / name).read_bytes() for name in ("report.json", "report.md")}


def test_a_report_is_written_again_from_the_stored_runs(
    run: Run,
    results: Path,
    layout: CacheLayout,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(*args: object, **kwargs: object) -> NoReturn:
        raise AssertionError("the report started a process")

    assert run(day=DAY) == 0
    assert run("--new", day=DAY) == 0
    assert run("--new", day=LATER) == 0
    written = {day: report_files(results, day) for day in (DAY, LATER)}
    assert not layout.root.exists()
    monkeypatch.setattr(subprocess, "Popen", refuse)
    for day, options in ((LATER, ()), (DAY, ("--date", DAY)), (LATER, ("--date", LATER))):
        for name in written[day]:
            (results / day / name).unlink()
        capsys.readouterr()
        assert report(results, *options) == 0
        captured = capsys.readouterr()
        assert (captured.out, captured.err) == (f"{results / day / 'report.md'}\n", "")
        assert {each: report_files(results, each) for each in written} == written
    assert not layout.root.exists()


def test_without_a_run_there_is_no_report(
    run: Run, results: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def refused(*options: str) -> str:
        assert report(results, *options) == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err.startswith("crossguard-eval: ")
        assert captured.err.count("\n") == 1
        return captured.err

    assert "there is no run in " in refused()
    assert "was started on 2026-01-09" in refused("--date", DAY)
    assert not results.exists()
    (results / DAY).mkdir(parents=True)
    assert "there is no run in " in refused()
    assert "was started on 2026-01-09" in refused("--date", DAY)
    assert list((results / DAY).iterdir()) == []

    assert run(day=DAY) == 0
    capsys.readouterr()
    assert "was started on 2026-01-10" in refused("--date", LATER)
    assert not (results / LATER).exists()


@pytest.mark.parametrize(
    "text", ["2026-1-2", "20260102", "2026-W01-5", "2026-02-30", "today", "", " 2026-01-02"]
)
def test_a_date_in_another_form_is_a_usage_error(
    text: str, results: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as caught:
        report(results, "--date", text)
    assert caught.value.code == 2
    assert "argument --date: not a date in the form YYYY-MM-DD" in capsys.readouterr().err


def test_a_broken_run_leaves_the_present_report(
    run: Run, results: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run() == 0
    before = report_files(results, DAY)
    (results / DAY / "e1-silent-control" / "outcomes" / f"{TWO}.json").write_text("{")
    capsys.readouterr()
    assert report(results) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    where = f"{DAY}/e1-silent-control/outcomes/{TWO}.json"
    assert captured.err.startswith(f"crossguard-eval: {where}: ")
    assert captured.err.count("\n") == 1
    assert report_files(results, DAY) == before


# --- hostile answers -----------------------------------------------------------------------------

WORD: Final = "zzzmarker"
HOSTILE: Final = (
    f"{WORD}\n\x1b[31m{WORD}` | [{WORD}](https://example.com/{WORD}) |\n| {WORD} | --- |\n"
)
# Every text field of a record is filled, except these.
_REFUSED: Final = "another value than the declared or given one ends the run"
_PATTERN: Final = "its pattern leaves no room for a word"
LEFT_OUT: Final[Mapping[str, str]] = {
    "RunAttempt.repo": _REFUSED,
    "RunAttempt.head_sha": _REFUSED,
    "VerdictEnvelope.model_id": _REFUSED,
    "VerdictEnvelope.prompt_version": _REFUSED,
    "DecisionRecord.model_id": _REFUSED,
    "DecisionRecord.prompt_version": _REFUSED,
    "DecisionRecord.audit_event_id": _PATTERN,
    "Finding.cwe": _PATTERN,
    "FindingVerdict.cwe": _PATTERN,
    "NetNewFinding.cwe": _PATTERN,
    "RunRecord.ledger_head": _PATTERN,
    "VerdictEnvelope.input_digest": _PATTERN,
}
_SCHEMA: Final[dict[str, Any]] = RunRecord.model_json_schema()
_MODELS: Final[dict[str, Any]] = {**_SCHEMA["$defs"], "RunRecord": _SCHEMA}


def _options(schema: Mapping[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """What a value can be: the name of its model, if it is one, and the schema."""
    options: list[tuple[str, dict[str, Any]]] = []
    for option in schema.get("anyOf", [schema]):
        name = option.get("$ref", "").removeprefix("#/$defs/")
        options.append((name, _MODELS.get(name, option)))
    return options


def _is_text(schema: Mapping[str, Any]) -> bool:
    return schema.get("type") == "string" and "enum" not in schema and "const" not in schema


def _holds_text(schema: Mapping[str, Any]) -> bool:
    return any(
        _is_text(option) or ("items" in option and _holds_text(option["items"]))
        for _, option in _options(schema)
    )


def text_fields() -> set[str]:
    """Every field of a record, or of a part of it, that holds text, as pydantic lists them."""
    return {
        f"{name}.{field}"
        for name, model in _MODELS.items()
        for field, schema in model.get("properties", {}).items()
        if _holds_text(schema)
    }


def filled(value: Any, schema: Mapping[str, Any], place: str, seen: set[str]) -> Any:
    """A value of a record as JSON, with the marker in every text that is not left out."""
    unchanged: Any = value
    if place in LEFT_OUT:
        return unchanged
    for name, option in _options(schema):
        if _is_text(option):
            seen.add(place)
            # A pattern allows no more than the word itself.
            return WORD if "pattern" in option else HOSTILE
        if isinstance(value, dict) and "properties" in option:
            fields = cast("dict[str, Any]", value)
            return {
                field: filled(part, option["properties"][field], f"{name}.{field}", seen)
                for field, part in fields.items()
            }
        if isinstance(value, list) and "items" in option:
            parts = cast("list[Any]", value)
            return [filled(part, option["items"], place, seen) for part in parts]
    return unchanged


def hostile_record(record: RunRecord) -> tuple[RunRecord, set[str]]:
    seen: set[str] = set()
    data = filled(record.model_dump(mode="json"), {"$ref": "#/$defs/RunRecord"}, "", seen)
    return RunRecord.model_validate(data), seen


def full_parts() -> tuple[Finding, VerdictEnvelope, DecisionRecord]:
    """One of each part of a record, so that every model below a record is there."""
    advisory = ScaAdvisory(package="p", advisory_id="a", fix_available=True)
    finding = Finding.model_validate(
        dict(examples.finding()) | {"finding_class": FindingClass.SCA, "sca": advisory}
    )
    waiver = Waiver(kind=ReviewCommandKind.WAIVE, approver_id=1, reason="r", comment_id=1)
    decision = examples.decision_record().model_copy(update={"waiver": waiver})
    return finding, examples.verdict_envelope(), decision


def test_no_text_of_a_system_reaches_a_report(
    run: Run,
    results: Path,
    make_record: MakeRecord,
    make_scripted: MakeScripted,
    capfd: pytest.CaptureFixture[str],
) -> None:
    finding, envelope, decision = full_parts()
    filled_fields: set[str] = set()
    pauses = [SystemPaused(HOSTILE)]

    def answer(pull_request: PullRequestMaterial) -> Review:
        number = pull_request.changed_files[0].path[-4]
        if number == "2":
            raise type(HOSTILE, (RuntimeError,), {})(HOSTILE)
        if number == "3" and pauses:
            raise pauses.pop()
        record = make_record(
            pull_request, findings=[finding], envelopes=[envelope], decisions=[decision]
        ).model_copy(update={"files_not_analysed": ["file"]})
        record, seen = hostile_record(record)
        filled_fields.update(seen)
        return Review(record)

    def check_output() -> str:
        captured = capfd.readouterr()
        assert WORD not in captured.out
        assert captured.err.count("\n") == 1
        assert captured.err[:-1].isprintable()
        for name, data in report_files(results, DAY).items():
            assert WORD.encode() not in data, name
        return captured.err

    model = ModelIdentity(
        provider=envelope.provider,
        model_id=envelope.model_id,
        prompt_version=envelope.prompt_version,
    )
    system = make_scripted(answer, model=model)
    assert run(system=system) == 1
    assert rf"the system paused ({WORD}\\n\\x1b[31m" in check_output()
    assert run(system=system) == 1
    assert WORD not in check_output()

    # A field that a contract gains later is filled here too, or this test says that it is not.
    assert set(LEFT_OUT) <= text_fields()
    assert filled_fields == text_fields() - set(LEFT_OUT)
    for case_id in (ONE, TWO, THREE):
        stored = results / DAY / "e1-scripted" / "outcomes" / f"{case_id}.json"
        assert WORD in stored.read_text("utf-8")
    [stored_run] = Report.model_validate_json(report_files(results, DAY)["report.json"]).runs
    values = {row.measure: row.value for row in stored_run.rows if row.level is None}
    assert (values[Measure.CASES_COMPLETED], values[Measure.CASES_FAILED]) == (2, 1)

    before = report_files(results, DAY)
    assert report(results) == 0
    assert capfd.readouterr().err == ""
    assert report_files(results, DAY) == before
