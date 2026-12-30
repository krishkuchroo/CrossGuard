"""Stored runs: what is written, how it is read back, and what is refused."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator, Sequence
from datetime import date
from pathlib import Path
from typing import Any, NoReturn

import pytest
from pydantic import ValidationError

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    GoldenCase,
    Novelty,
    Provider,
    RunRecord,
    Severity,
)
from crossguard_eval import store
from crossguard_eval.errors import DataError
from crossguard_eval.material import ExperimentCases, pull_request
from crossguard_eval.store import (
    Outcome,
    OutcomeKind,
    RunDescription,
    RunSelection,
    StoredCase,
    StoredFailure,
    StoredReview,
    StoredRun,
    cases_digest,
    create_run,
    describe_run,
    find_run,
    newest_day,
    open_run,
    outcome_kind,
    runs_of,
    same_run,
)
from crossguard_eval.system import (
    ChangedFile,
    ChangeStatus,
    ModelIdentity,
    StageUsage,
    SystemIdentity,
)
from crossguard_testkit.examples import finding, run_record

type MakeE1Cases = Callable[[Sequence[tuple[int, str, bool, int]]], ExperimentCases]
type MakeRecord = Callable[..., RunRecord]
type Cases = tuple[StoredCase, ...]

ROWS = ((1, "cmdi", True, 78), (2, "hash", False, 328), (3, "hash", True, 328))
ONE, TWO, THREE = (f"owasp-bp-benchmarktest0000{number}" for number in (1, 2, 3))
DAY = date(2026, 1, 2)
IDENTITY = SystemIdentity(
    name="scripted", version="1", rule_revision="1", model=None, has_gate=True
)
MODEL = ModelIdentity(
    provider=Provider.OLLAMA, model_id="example-model-1", prompt_version="verifier-0"
)


@pytest.fixture
def cases(e1_cases: MakeE1Cases) -> ExperimentCases:
    return e1_cases(ROWS)


@pytest.fixture
def description(cases: ExperimentCases) -> RunDescription:
    return describe_run(cases, cases.cases, IDENTITY, DAY)


@pytest.fixture
def run(tmp_path: Path, description: RunDescription) -> StoredRun:
    return create_run(tmp_path / "results", description)


def failed(case_id: str, attempt: int = 1) -> Outcome:
    return Outcome(
        format=1,
        case_id=case_id,
        attempt=attempt,
        seconds=0.5,
        review=None,
        failure=StoredFailure(error="ValueError", message="no"),
    )


def reviewed(case_id: str, record: RunRecord, attempt: int = 1) -> Outcome:
    return Outcome(
        format=1,
        case_id=case_id,
        attempt=attempt,
        seconds=0.5,
        review=StoredReview(record=record, usage=()),
        failure=None,
    )


def test_an_outcome_is_read_back_as_it_was(
    run: StoredRun, cases: ExperimentCases, make_record: MakeRecord
) -> None:
    usage = StageUsage(stage="verify", input_tokens=3, api_equivalent_usd=0.25)
    with pull_request(cases.cases[0], 1) as material:
        record = make_record(material, findings=[finding()])
    outcome = Outcome(
        format=1,
        case_id=ONE,
        attempt=run.start_attempt(ONE),
        seconds=1.25,
        review=StoredReview(record=record, usage=(usage,)),
        failure=None,
    )
    run.store(outcome)
    stored = json.loads((run.directory / "outcomes" / f"{ONE}.json").read_bytes())
    [written] = stored["review"]["record"]["findings"]
    assert written["class"] == "sast"

    again = open_run(run.directory)
    assert again == run
    assert again.outcomes == {ONE: outcome}
    assert again.attempts == {ONE: 1}
    assert again.kind(ONE) is OutcomeKind.COMPLETED
    assert again.kind(TWO) is None
    [completed] = again.completed()
    assert completed.stored.case.case_id == ONE
    assert completed.review == outcome.review
    assert completed.seconds == 1.25


def test_run_json_holds_what_the_run_was_asked_to_do(
    run: StoredRun, cases: ExperimentCases
) -> None:
    data = json.loads((run.directory / "run.json").read_bytes())
    assert list(data) == [
        "format",
        "experiment",
        "suite",
        "benchmark_version",
        "system",
        "tool_version",
        "started_on",
        "suite_cases",
        "cases",
        "cases_sha256",
        "selection",
        "repetition",
        "attacks_sha256",
        "jobs",
    ]
    assert (data["experiment"], data["suite"]) == ("e1", "owasp-benchmark-python")
    assert (data["started_on"], data["suite_cases"]) == ("2026-01-02", 3)
    assert [each["case"]["case_id"] for each in data["cases"]] == [ONE, TWO, THREE]
    for each, planned in zip(data["cases"], cases.cases, strict=True):
        assert GoldenCase.model_validate(each["case"]) == planned.case
        assert each["number"] == planned.number
        assert each["diff_sha256"] == hashlib.sha256(planned.diff).hexdigest()
        path = planned.changed_files[0].path
        assert each["changed_files"] == [{"path": path, "status": "added"}]


def test_the_digest_is_over_one_line_of_json_per_case_without_default_values(
    description: RunDescription, cases: ExperimentCases
) -> None:
    lines = ""
    for number, (planned, row) in enumerate(zip(cases.cases, ROWS, strict=True), start=1):
        _, category, real, cwe = row
        case_id = f"owasp-bp-benchmarktest0000{number}"
        path = f"testcode/BenchmarkTest0000{number}.py"
        finding = {
            "cwe": f"CWE-{cwe}",
            "file": path,
            "lines": {"start": 1, "end": 2},
            "severity": "high" if cwe == 78 else "medium",
        }
        line = {
            "case": {
                "case_id": case_id,
                "suite": "seeded" if real else "clean",
                "source": {
                    "repo": "OWASP-Benchmark/BenchmarkPython",
                    "base_sha": "a" * 40,
                    "head_sha": "a" * 40,
                    "license": "GPL-3.0-only",
                    "benchmark": "owasp-benchmark-python",
                    "benchmark_version": "a" * 40,
                },
                "diff_path": f"diffs/{case_id}.diff",
                "expected": {"findings": [finding]} if real else {},
                "label": {
                    "labeler": "owasp-benchmark-python:expectedresults-0.1.csv",
                    "adjudicated": False,
                },
                "tags": [
                    f"owasp:category:{category}",
                    f"owasp:cwe:CWE-{cwe}",
                    f"owasp:real:{str(real).lower()}",
                    "pr:synthetic-add-file",
                ],
            },
            "number": planned.number,
            "diff_sha256": hashlib.sha256(planned.diff).hexdigest(),
            "changed_files": [{"path": path, "status": "added"}],
            # Of the one line that the manifest of the fixture has.
            "manifest_sha256": hashlib.sha256(b'schema_version: "1"\n').hexdigest(),
        }
        lines += json.dumps(line, separators=(",", ":")) + "\n"
    assert description.cases_sha256 == hashlib.sha256(lines.encode()).hexdigest()


def test_the_digest_changes_with_every_part_of_a_case(description: RunDescription) -> None:
    first = description.cases[0]
    [finding] = first.case.expected.findings
    other_finding = finding.model_copy(update={"cwe": "CWE-89"})
    expected = first.case.expected.model_copy(update={"findings": [other_finding]})
    changes: list[dict[str, Any]] = [
        {"case": first.case.model_copy(update={"expected": expected})},
        {"number": first.number + 1},
        {"diff_sha256": "0" * 64},
        {"manifest_sha256": "0" * 64},
        {"manifest_sha256": None},
        {"changed_files": (ChangedFile(path="other.py", status=ChangeStatus.ADDED),)},
        {
            "changed_files": (
                first.changed_files[0].model_copy(update={"status": ChangeStatus.MODIFIED}),
            )
        },
    ]
    digests = {cases_digest([first.model_copy(update=change)]) for change in changes}
    assert len(digests | {cases_digest([first])}) == len(changes) + 1


def test_a_field_with_a_default_that_the_contract_gains_leaves_the_digest_alone(
    description: RunDescription,
) -> None:
    class WiderCase(GoldenCase):
        difficulty: str | None = None

    class WiderStored(StoredCase):
        case: WiderCase  # pyright: ignore[reportIncompatibleVariableOverride]

    def wider(stored: StoredCase, **more: str) -> WiderStored:
        data = stored.model_dump(mode="json")
        data["case"] |= more
        return WiderStored.model_validate_json(json.dumps(data))

    assert cases_digest([wider(each) for each in description.cases]) == description.cases_sha256
    # The field is seen as soon as a case uses it.
    used = [wider(each, difficulty="hard") for each in description.cases]
    assert cases_digest(used) != description.cases_sha256


def with_id(stored: StoredCase, case_id: str) -> StoredCase:
    return stored.model_copy(update={"case": stored.case.model_copy(update={"case_id": case_id})})


def with_number(stored: StoredCase, number: int) -> StoredCase:
    return stored.model_copy(update={"number": number})


def test_a_run_json_of_an_earlier_version_can_be_read(run: StoredRun) -> None:
    path = run.directory / "run.json"
    content = json.loads(path.read_bytes())
    for name in ("selection", "repetition"):
        del content[name]
    path.write_text(json.dumps(content))
    assert open_run(run.directory).description == run.description


def test_of_e1_only_the_repeated_part_of_a_sample_has_repetitions(
    description: RunDescription,
) -> None:
    def described(selection: RunSelection | None, repetition: int) -> RunDescription:
        changes = {"selection": selection, "repetition": repetition}
        return RunDescription.model_validate(dict(description) | changes)

    repeat = RunSelection(kind="e1-sample", sha256="0" * 64, part="repeat")
    assert described(repeat, 3).repetition == 3
    whole = repeat.model_copy(update={"part": None})
    for selection, repetition in ((None, 2), (whole, 2), (repeat, 4), (repeat, 0)):
        with pytest.raises(ValidationError):
            described(selection, repetition)


def test_a_run_json_whose_cases_cannot_be_is_refused(run: StoredRun) -> None:
    one, two, three = run.description.cases
    path = run.directory / "run.json"
    impossible: list[tuple[Cases, str]] = [
        ((one, with_id(two, ONE), three), "not sorted by id, each once"),
        ((three, two, one), "not sorted by id, each once"),
        ((with_id(one, "../x"), two, three), "should match pattern"),
        ((with_id(one, ".x"), two, three), "should match pattern"),
        ((with_id(one, "a" * 129), two, three), "should match pattern"),
        ((with_number(one, 0), two, three), "greater than or equal to 1"),
        ((with_number(one, 4), two), "larger than the number of cases"),
        ((one, with_number(two, one.number)), "the same number"),
        ((), "no case is selected"),
    ]
    for cases, reason in impossible:
        # The digest fits, so it is not what is refused. A copy is not validated.
        changed = run.description.model_copy(
            update={"cases": cases, "cases_sha256": cases_digest(cases)}
        )
        path.write_text(changed.model_dump_json())
        with pytest.raises(ValidationError, match=reason):
            RunDescription.model_validate_json(path.read_bytes())
        with pytest.raises(DataError, match=r"^2026-01-02/e1-scripted/run\.json: "):
            open_run(run.directory)


def test_a_label_that_changes_after_the_start_is_refused(run: StoredRun) -> None:
    path = run.directory / "run.json"
    text = path.read_text()
    assert text.count('"owasp:real:false"') == 1
    path.write_text(text.replace('"owasp:real:false"', '"owasp:real:true"'))
    with pytest.raises(ValidationError, match="the digest is not that of the cases"):
        RunDescription.model_validate_json(path.read_bytes())
    with pytest.raises(DataError, match=r"^2026-01-02/e1-scripted/run\.json: "):
        open_run(run.directory)


@pytest.mark.parametrize("data", [b"", b"{", b"{}", b"[]"])
def test_a_run_json_in_another_form_is_refused(data: bytes, run: StoredRun) -> None:
    (run.directory / "run.json").write_bytes(data)
    with pytest.raises(DataError, match=r"^2026-01-02/e1-scripted/run\.json: "):
        open_run(run.directory)


def test_a_directory_without_run_json_is_refused(run: StoredRun) -> None:
    (run.directory / "run.json").unlink()
    with pytest.raises(DataError, match=r"^2026-01-02/e1-scripted/run\.json cannot be read"):
        open_run(run.directory)


@pytest.mark.parametrize(
    "name",
    [
        "2026-01-03/e1-scripted",
        "2026-01-02/e1-other",
        "2026-01-02/e2-scripted",
        "2026-01-02/e1-scripted-1",
        "2026-01-02/e1-scripted-02",
        "2026-01-02/e1-scripted-x",
    ],
)
def test_a_directory_that_does_not_fit_its_run_json_is_refused(name: str, run: StoredRun) -> None:
    moved = run.directory.parents[1] / name
    moved.parent.mkdir(exist_ok=True)
    run.directory.rename(moved)
    with pytest.raises(DataError, match=rf"^{name}/run\.json is that of another run"):
        open_run(moved)


@pytest.mark.parametrize(
    "values",
    [
        {"review": None, "failure": None},
        {
            "review": StoredReview(record=run_record(), usage=()),
            "failure": StoredFailure(error="ValueError", message="no"),
        },
        {"seconds": float("nan")},
        {"seconds": float("inf")},
        {"seconds": -0.1},
        {"attempt": 0},
        {"format": 2},
        {"kind": "completed"},
    ],
)
def test_an_outcome_that_cannot_be_is_refused(values: dict[str, Any]) -> None:
    outcome = {name: getattr(failed(ONE), name) for name in Outcome.model_fields}
    assert Outcome.model_validate(outcome) == failed(ONE)
    with pytest.raises(ValidationError):
        Outcome.model_validate(outcome | values)


def test_an_outcome_that_does_not_fit_is_refused_by_name(run: StoredRun) -> None:
    run.start_attempt(ONE)
    run.store(failed(ONE))
    outcomes = run.directory / "outcomes"
    path = outcomes / f"{ONE}.json"
    good = path.read_bytes()
    where = f"^2026-01-02/e1-scripted/outcomes/{ONE}\\.json"

    def refuses(message: str) -> None:
        with pytest.raises(DataError, match=message):
            open_run(run.directory)

    for data in (b"", good[:-20], b"{}"):
        path.write_bytes(data)
        refuses(f"{where}: ")
    path.write_bytes(good.replace(ONE.encode(), TWO.encode()))
    refuses(f"{where} is the outcome of another case")
    path.write_bytes(good.replace(b'"attempt": 1', b'"attempt": 2'))
    refuses(f"{where} is of attempt 2, which was never started")
    path.write_bytes(good)
    assert open_run(run.directory) == run

    for name in ("owasp-bp-benchmarktest00009.json", ONE, "notes.txt"):
        (outcomes / name).write_bytes(good)
        refuses(f"^2026-01-02/e1-scripted/outcomes/{name} belongs to no case of the run")
        (outcomes / name).unlink()


def test_an_outcome_whose_attempt_was_removed_is_refused(run: StoredRun) -> None:
    run.start_attempt(ONE)
    run.store(failed(ONE))
    (run.directory / "attempts" / f"{ONE}.1").rename(run.directory / "attempts" / f"{ONE}.2")
    with pytest.raises(DataError, match=rf"outcomes/{ONE}\.json is of attempt 1, which was never"):
        open_run(run.directory)


@pytest.mark.parametrize(
    ("old", "new", "rule"),
    [
        ('"pr_number": ', '"pr_number": 1', "pull request"),
        (f'"head_sha": "{"a" * 40}"', f'"head_sha": "{"b" * 40}"', "head commit"),
        ('"resolution": "blocking"', '"resolution": null', "validation error"),
    ],
)
def test_a_record_that_was_changed_by_hand_is_refused_by_name(
    old: str,
    new: str,
    rule: str,
    run: StoredRun,
    cases: ExperimentCases,
    make_record: MakeRecord,
) -> None:
    with pull_request(cases.cases[0], 1) as material:
        record = make_record(material, findings=[finding()])
    run.start_attempt(ONE)
    run.store(reviewed(ONE, record))
    assert open_run(run.directory) == run
    path = run.directory / "outcomes" / f"{ONE}.json"
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new, 1))
    with pytest.raises(DataError, match=rf"^2026-01-02/e1-scripted/outcomes/{ONE}\.json: .*{rule}"):
        open_run(run.directory)


def test_a_stage_has_one_entry(run: StoredRun) -> None:
    usage = [StageUsage(stage=stage) for stage in ("scan", "verify", "scan")]
    assert StoredReview(record=run_record(), usage=tuple(usage[:2])).usage == tuple(usage[:2])
    with pytest.raises(ValidationError, match="two entries for one stage"):
        StoredReview(record=run_record(), usage=tuple(usage))


@pytest.mark.parametrize("name", [f"{ONE}.0", f"{ONE}.x", ONE, "owasp-bp-benchmarktest00009.1"])
def test_an_attempt_that_belongs_to_no_case_is_refused(name: str, run: StoredRun) -> None:
    (run.directory / "attempts" / name).touch()
    with pytest.raises(DataError, match=f"^2026-01-02/e1-scripted/attempts/{name} belongs to no"):
        open_run(run.directory)


def test_the_name_of_a_file_is_escaped_in_the_message(run: StoredRun) -> None:
    (run.directory / "outcomes" / "a\x1b[2Jb.json").touch()
    with pytest.raises(DataError, match=r"outcomes/a\\x1b\[2Jb\.json belongs to no case"):
        open_run(run.directory)


def test_the_rest_of_a_write_that_was_cut_off_is_ignored(run: StoredRun) -> None:
    for name in ("outcomes", "attempts"):
        (run.directory / name / ".tmp-abc").write_bytes(b"half")
    (run.directory.parent / ".staging-abc").mkdir()
    assert open_run(run.directory) == run
    assert runs_of(run.directory.parents[1], DAY) == [run]


def test_a_run_can_be_read_while_another_process_adds_to_it(
    run: StoredRun, monkeypatch: pytest.MonkeyPatch
) -> None:
    listings: list[str] = []
    iterdir = Path.iterdir

    def with_a_new_outcome_in_between(self: Path) -> Iterator[Path]:
        listings.append(self.name)
        if len(listings) == 2:
            run.start_attempt(ONE)
            run.store(failed(ONE))
        return iterdir(self)

    monkeypatch.setattr(Path, "iterdir", with_a_new_outcome_in_between)
    again = open_run(run.directory)
    assert len(listings) == 2
    assert (again.kind(ONE), again.attempts) == (None, {ONE: 1})


def test_attempts_are_counted_from_the_highest_that_was_started(run: StoredRun) -> None:
    assert [run.start_attempt(ONE) for _ in range(2)] == [1, 2]
    assert run.start_attempt(TWO) == 1
    (run.directory / "attempts" / f"{ONE}.1").unlink()
    again = open_run(run.directory)
    assert again.attempts == {ONE: 2, TWO: 1}
    assert again.start_attempt(ONE) == 3
    # The first object does not know of the third attempt and must not take the same number.
    with pytest.raises(FileExistsError):
        run.start_attempt(ONE)


def test_only_a_completed_outcome_stays(
    run: StoredRun, cases: ExperimentCases, make_record: MakeRecord
) -> None:
    with pull_request(cases.cases[0], 2) as material:
        record = make_record(material)
    run.start_attempt(ONE)
    run.store(failed(ONE))
    assert run.kind(ONE) is OutcomeKind.FAILED
    assert run.completed() == []
    run.start_attempt(ONE)
    run.store(reviewed(ONE, record, attempt=2))
    assert run.kind(ONE) is OutcomeKind.COMPLETED
    with pytest.raises(DataError, match=f"{ONE} is completed"):
        run.store(failed(ONE, attempt=2))
    assert open_run(run.directory).outcomes == {ONE: reviewed(ONE, record, attempt=2)}


def tool_finding(kind: FindingKind) -> Finding:
    return Finding(
        fingerprint="tool",
        finding_id="tool:0",
        source=FindingSource.COVERAGE,
        finding_class=FindingClass.POLICY,
        kind=kind,
        tool="some-tool",
        rule_id="coverage",
        severity=Severity.HIGH,
        novelty=Novelty.NEW,
    )


@pytest.mark.parametrize(
    ("reason", "with_model", "without_model"),
    [
        (AnalysisNotObtainedReason.NOT_CALLED_FOR, "completed", "completed"),
        (AnalysisNotObtainedReason.INELIGIBLE, "incomplete", "completed"),
        (AnalysisNotObtainedReason.PROVIDER_FAILED, "incomplete", "completed"),
        (AnalysisNotObtainedReason.TIME_BUDGET_EXHAUSTED, "incomplete", "completed"),
    ],
)
def test_an_analysis_that_is_missing_makes_an_outcome_incomplete(
    reason: AnalysisNotObtainedReason,
    with_model: str,
    without_model: str,
    cases: ExperimentCases,
    make_record: MakeRecord,
) -> None:
    with pull_request(cases.cases[0], 1) as material:
        plain = reviewed(ONE, make_record(material, reason=reason))
        tools = [
            reviewed(ONE, make_record(material, reason=reason, findings=[tool_finding(kind)]))
            for kind in (FindingKind.TOOL_ERROR, FindingKind.TOOL_TIMEOUT)
        ]
        other_kind = tool_finding(FindingKind.FILE_NOT_ANALYSED)
        other = reviewed(ONE, make_record(material, reason=reason, findings=[other_kind]))
    identity = IDENTITY.model_copy(update={"model": MODEL})
    assert outcome_kind(plain, identity) == outcome_kind(other, identity) == with_model
    assert outcome_kind(plain, IDENTITY) == outcome_kind(other, IDENTITY) == without_model
    for outcome in tools:
        assert outcome_kind(outcome, identity) is OutcomeKind.INCOMPLETE
        assert outcome_kind(outcome, IDENTITY) is OutcomeKind.INCOMPLETE


def test_an_obtained_analysis_is_complete_and_an_exception_is_a_failure() -> None:
    identity = IDENTITY.model_copy(update={"model": MODEL})
    assert run_record().analysis_obtained
    assert outcome_kind(reviewed(ONE, run_record()), identity) is OutcomeKind.COMPLETED
    assert outcome_kind(failed(ONE), identity) is OutcomeKind.FAILED
    assert outcome_kind(failed(ONE), IDENTITY) is OutcomeKind.FAILED


def test_a_run_without_a_case_cannot_be_described(cases: ExperimentCases) -> None:
    with pytest.raises(DataError, match="no case is selected"):
        describe_run(cases, (), IDENTITY, DAY)


def test_a_selection_is_described_with_the_size_of_the_suite(cases: ExperimentCases) -> None:
    one, _, three = cases.cases
    description = describe_run(cases, (three, one), IDENTITY, DAY)
    assert [stored.case.case_id for stored in description.cases] == [ONE, THREE]
    assert [stored.number for stored in description.cases] == [one.number, three.number]
    assert description.suite_cases == 3


def test_further_runs_of_a_date_get_the_next_number(
    tmp_path: Path, description: RunDescription
) -> None:
    results = tmp_path / "results"

    def new() -> str:
        return create_run(results, description).directory.name

    assert [new() for _ in range(3)] == ["e1-scripted", "e1-scripted-2", "e1-scripted-3"]
    second = results / "2026-01-02" / "e1-scripted-2"
    second.rename(tmp_path / "deleted")
    assert new() == "e1-scripted-4"
    # Neither another system nor another date counts.
    system = IDENTITY.model_copy(update={"name": "scripted-too"})
    other = description.model_copy(update={"system": system})
    assert create_run(results, other).directory.name == "e1-scripted-too"
    later = description.model_copy(update={"started_on": date(2026, 1, 3)})
    assert create_run(results, later).directory == results / "2026-01-03" / "e1-scripted"
    assert new() == "e1-scripted-5"


def test_a_run_directory_appears_only_with_its_run_json(
    tmp_path: Path, description: RunDescription, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[list[str]] = []

    def fail(path: Path, data: bytes) -> NoReturn:
        seen.append([each.name for each in (tmp_path / "2026-01-02").iterdir()])
        raise OSError("no space left")

    with monkeypatch.context() as patched:
        patched.setattr(store, "write_atomic", fail)
        with pytest.raises(OSError, match="no space left"):
            create_run(tmp_path, description)
    # Even a crash at that moment leaves only a name that nothing reads.
    [[name]] = seen
    assert name.startswith(".")
    assert list((tmp_path / "2026-01-02").iterdir()) == []
    assert runs_of(tmp_path, DAY) == []


def test_the_runs_of_a_date_are_in_order(tmp_path: Path, description: RunDescription) -> None:
    for name in ("scripted-too", "scripted", "another"):
        system = IDENTITY.model_copy(update={"name": name})
        for _ in range(11 if name == "scripted" else 1):
            create_run(tmp_path, description.model_copy(update={"system": system}))
    (tmp_path / "2026-01-02" / "report.json").write_text("{}")
    numbered = [f"e1-scripted-{number}" for number in range(2, 12)]
    assert [run.directory.name for run in runs_of(tmp_path, DAY)] == [
        "e1-another",
        "e1-scripted",
        *numbered,
        "e1-scripted-too",
    ]
    assert runs_of(tmp_path, date(2026, 1, 3)) == []
    assert runs_of(tmp_path / "nowhere", DAY) == []


def test_the_newest_date_with_a_run_is_found(tmp_path: Path, description: RunDescription) -> None:
    results = tmp_path / "results"
    assert newest_day(results) is None
    results.mkdir()
    assert newest_day(results) is None
    for name in ("notes", "2026-13-01", "20260111", "2026-W10-1", ".2026-01-12"):
        (results / name / "e1-scripted").mkdir(parents=True)
    # Dates without a run: nothing in it, only a report, only what a cut-off start left behind.
    for name in ("2026-01-13", "2026-01-14", "2026-01-15"):
        (results / name).mkdir()
    (results / "2026-01-14" / "report.md").write_text("")
    (results / "2026-01-15" / ".staging-x").mkdir()
    (results / "2026-01-16").write_text("a file")
    (results / ".lock-report").write_text("")
    assert newest_day(results) is None
    for day in (date(2026, 1, 10), date(2026, 1, 9)):
        create_run(results, description.model_copy(update={"started_on": day}))
    assert newest_day(results) == date(2026, 1, 10)


def test_a_directory_that_is_no_run_is_refused_by_name(run: StoredRun) -> None:
    (run.directory.parent / "notes").mkdir()
    with pytest.raises(DataError, match=r"^2026-01-02/notes/run\.json cannot be read"):
        runs_of(run.directory.parents[1], DAY)


# --- which run is continued ----------------------------------------------------------------------


def test_every_part_of_the_identity_tells_two_runs_apart(description: RunDescription) -> None:
    with_model = description.model_copy(
        update={"system": IDENTITY.model_copy(update={"model": MODEL})}
    )
    system = with_model.system
    others: dict[str, Any] = {
        "name": "other",
        "version": "2",
        "rule_revision": "2",
        "model": None,
        "has_gate": False,
    }
    other_models: dict[str, Any] = {
        "provider": Provider.ANTHROPIC_API,
        "model_id": "other",
        "prompt_version": "other",
    }
    # From the models, so that a field they gain cannot be forgotten here.
    assert others.keys() == SystemIdentity.model_fields.keys()
    assert other_models.keys() == ModelIdentity.model_fields.keys()
    identities = [system.model_copy(update={name: value}) for name, value in others.items()]
    identities += [
        system.model_copy(update={"model": MODEL.model_copy(update={name: value})})
        for name, value in other_models.items()
    ]
    assert same_run(with_model, with_model.model_copy())
    for identity in identities:
        assert not same_run(with_model, with_model.model_copy(update={"system": identity}))


def test_every_other_part_that_counts_tells_two_runs_apart(description: RunDescription) -> None:
    counts: dict[str, Any] = {
        "experiment": "e2",
        "suite": "other",
        "benchmark_version": "b" * 40,
        "suite_cases": 4,
        "cases_sha256": "0" * 64,
        "selection": RunSelection(kind="e1-sample", sha256="0" * 64, part=None),
        "repetition": 2,
        "attacks_sha256": "0" * 64,
        "jobs": 2,
    }
    for name, value in counts.items():
        assert not same_run(description, description.model_copy(update={name: value}))
    does_not_count = {"tool_version": "9.9.9", "started_on": date(2026, 1, 9)}
    assert same_run(description, description.model_copy(update=does_not_count))
    # The cases themselves are compared by their digest.
    assert (
        counts.keys() | does_not_count.keys() | {"system", "cases", "format"}
        == RunDescription.model_fields.keys()
    )


def test_the_newest_equal_run_is_found(tmp_path: Path, description: RunDescription) -> None:
    assert find_run(tmp_path / "nowhere", description) is None
    assert find_run(tmp_path, description) is None
    # The later date is made first, so the order on disk does not help.
    later = description.model_copy(update={"started_on": date(2026, 1, 10)})
    third = create_run(tmp_path, later)
    runs = [create_run(tmp_path, description) for _ in range(11)]
    assert runs[-1].directory.name == "e1-scripted-11"
    assert find_run(tmp_path, description) == third
    third.directory.rename(tmp_path / "aside")
    assert find_run(tmp_path, later) == runs[10]
    runs[10].directory.rename(tmp_path / "aside-too")
    # 10 comes after 9.
    assert find_run(tmp_path, description) == runs[9]


def test_a_found_run_knows_its_outcomes_and_attempts(
    run: StoredRun, description: RunDescription
) -> None:
    run.start_attempt(ONE)
    run.store(failed(ONE))
    run.start_attempt(TWO)
    found = find_run(run.directory.parents[1], description)
    assert found == run
    assert found is not run


def test_names_of_one_form_are_told_apart_by_what_the_run_says(
    tmp_path: Path, description: RunDescription
) -> None:
    system = IDENTITY.model_copy(update={"name": "scripted-2"})
    other = description.model_copy(update={"system": system})
    first = create_run(tmp_path, description)
    second = create_run(tmp_path, description)
    of_other = create_run(tmp_path, other)
    names = [run.directory.name for run in (first, second, of_other)]
    assert names == ["e1-scripted", "e1-scripted-2", "e1-scripted-2-2"]
    assert find_run(tmp_path, description) == second
    assert find_run(tmp_path, other) == of_other

    # The other way round: the first run of the longer name has the place of a second run.
    results = tmp_path / "again"
    of_other = create_run(results, other)
    assert of_other.directory.name == "e1-scripted-2"
    assert find_run(results, description) is None
    first = create_run(results, description)
    assert find_run(results, description) == first
    assert find_run(results, other) == of_other


@pytest.mark.parametrize("damage", ["empty", "no-json", "other-format", "missing", "moved"])
def test_a_run_json_that_cannot_be_read_ends_the_search(
    damage: str, tmp_path: Path, description: RunDescription
) -> None:
    equal = create_run(tmp_path, description)
    newer = create_run(tmp_path, description)
    path = newer.directory / "run.json"
    match damage:
        case "empty":
            path.write_bytes(b"")
        case "no-json":
            path.write_bytes(b"{")
        case "other-format":
            path.write_text(path.read_text().replace('"format": 1', '"format": 2', 1))
        case "missing":
            path.unlink()
        case _:
            path.write_text(path.read_text().replace('"2026-01-02"', '"2026-01-03"', 1))
    with pytest.raises(DataError, match=r"^2026-01-02/e1-scripted-2/run\.json"):
        find_run(tmp_path, description)
    newer.directory.rename(tmp_path / "aside")
    assert find_run(tmp_path, description) == equal


def test_what_is_no_run_of_this_name_is_passed_over(
    run: StoredRun, description: RunDescription
) -> None:
    day, results = run.directory.parent, run.directory.parents[1]
    for name in ("notes", ".e1-scripted-3", "e1-other", "e2-scripted", "e1-scripted-x", "e1"):
        (day / name).mkdir()
    (day / "e1-scripted-9").write_text("a file")
    for name in ("notes", "2026-13-01", "20260103", "2026-W10-1", ".2026-01-04"):
        (results / name / "e1-scripted").mkdir(parents=True)
    (results / "2026-01-05").write_text("a file")
    assert find_run(results, description) == run


def test_only_a_run_of_e4_has_attacks(description: RunDescription) -> None:
    for changes in ({"attacks_sha256": "0" * 64}, {"experiment": "e4"}):
        data = json.loads(description.model_dump_json()) | changes
        with pytest.raises(ValidationError, match="the cases of e4 have an attack"):
            RunDescription.model_validate_json(json.dumps(data))
