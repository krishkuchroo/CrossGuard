"""The loop over the cases: one question per open case, and what each way of ending leaves."""

from __future__ import annotations

import json
import tempfile
import time
from collections.abc import Callable, Sequence
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from crossguard_contracts import AnalysisNotObtainedReason, Provider, RunRecord
from crossguard_eval.errors import DataError, EvalError
from crossguard_eval.material import ExperimentCases
from crossguard_eval.runner import run_cases, select_cases, utc_today
from crossguard_eval.store import OutcomeKind, StoredRun, create_run, describe_run, open_run
from crossguard_eval.system import (
    ModelIdentity,
    PullRequestMaterial,
    Review,
    StageUsage,
    System,
    SystemPaused,
)

type MakeE1Cases = Callable[[Sequence[tuple[int, str, bool, int]]], ExperimentCases]
type MakeRecord = Callable[..., RunRecord]
type MakeScripted = Callable[..., System]

ROWS = ((1, "cmdi", True, 78), (2, "hash", False, 328), (3, "hash", True, 328))
ONE, TWO, THREE = (f"owasp-bp-benchmarktest0000{number}" for number in (1, 2, 3))
DAY = date(2026, 1, 2)


@pytest.fixture
def cases(e1_cases: MakeE1Cases) -> ExperimentCases:
    return e1_cases(ROWS)


@pytest.fixture
def new_run(tmp_path: Path, cases: ExperimentCases) -> Callable[[System], StoredRun]:
    def new(system: System) -> StoredRun:
        return create_run(tmp_path, describe_run(cases, cases.cases, system.identity, DAY))

    return new


@pytest.fixture
def system(make_record: MakeRecord, make_scripted: MakeScripted) -> System:
    """It reviews every pull request without a finding."""

    def answer(pull_request: PullRequestMaterial) -> Review:
        return Review(make_record(pull_request))

    return make_scripted(answer)


def silent(line: str) -> None:
    """For the tests that do not look at the lines."""


def names_in(directory: Path) -> list[str]:
    return sorted(path.name for path in directory.iterdir())


def test_every_open_case_is_asked_once_in_the_order_of_the_ids(
    cases: ExperimentCases,
    new_run: Callable[[System], StoredRun],
    make_record: MakeRecord,
    make_scripted: MakeScripted,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked: list[tuple[str, int]] = []
    usage = (StageUsage(stage="scan", seconds=0.5),)
    # The start and the end of each review.
    clock = iter([10.0, 10.25, 20.0, 21.0, 30.0, 95.04])

    def answer(pull_request: PullRequestMaterial) -> Review:
        asked.append((pull_request.changed_files[0].path, pull_request.attempt))
        return Review(make_record(pull_request), usage)

    system = make_scripted(answer)
    run = new_run(system)
    lines: list[str] = []
    monkeypatch.setattr(time, "monotonic", lambda: next(clock))
    run_cases(run, cases, system, lines.append)
    assert asked == [(f"testcode/BenchmarkTest0000{number}.py", 1) for number in (1, 2, 3)]
    assert lines == [
        f"[1/3] {ONE}  completed  0.2 s",
        f"[2/3] {TWO}  completed  1.0 s",
        f"[3/3] {THREE}  completed  65.0 s",
    ]
    stored = open_run(run.directory)
    assert stored == run
    assert [each.seconds for each in stored.completed()][:2] == [0.25, 1.0]
    for each, planned in zip(stored.completed(), cases.cases, strict=True):
        assert each.review.record.run.pr_number == planned.number
        assert each.review.usage == usage

    run_cases(stored, cases, system, lines.append)
    assert len(asked) == len(lines) == 3


def test_an_exception_of_the_system_costs_one_case(
    cases: ExperimentCases,
    new_run: Callable[[System], StoredRun],
    make_record: MakeRecord,
    make_scripted: MakeScripted,
) -> None:
    class ProviderBroke(Exception):
        pass

    def answer(pull_request: PullRequestMaterial) -> Review:
        if pull_request.changed_files[0].path.endswith("2.py"):
            raise ProviderBroke("cut\n\x1b[2J" + "\u202e" + "x" * 300)
        return Review(make_record(pull_request))

    system = make_scripted(answer)
    run = new_run(system)
    lines: list[str] = []
    run_cases(run, cases, system, lines.append)
    assert [run.kind(case_id) for case_id in (ONE, TWO, THREE)] == [
        OutcomeKind.COMPLETED,
        OutcomeKind.FAILED,
        OutcomeKind.COMPLETED,
    ]
    assert lines[1].startswith(f"[2/3] {TWO}  failed  ")
    failure = json.loads((run.directory / "outcomes" / f"{TWO}.json").read_bytes())["failure"]
    assert failure["error"] == "ProviderBroke"
    assert failure["message"].startswith(r"cut\n\x1b[2J\u202exxx")
    assert len(failure["message"]) < 210
    assert all("cut" not in line for line in lines)
    assert open_run(run.directory) == run


def test_the_kind_of_an_incomplete_outcome_is_said(
    cases: ExperimentCases,
    new_run: Callable[[System], StoredRun],
    make_record: MakeRecord,
    make_scripted: MakeScripted,
) -> None:
    def answer(pull_request: PullRequestMaterial) -> Review:
        reason = AnalysisNotObtainedReason.PROVIDER_FAILED
        return Review(make_record(pull_request, reason=reason))

    model = ModelIdentity(provider=Provider.OLLAMA, model_id="example-1", prompt_version="1")
    system = make_scripted(answer, model=model)
    run = new_run(system)
    lines: list[str] = []
    run_cases(run, cases, system, lines.append)
    assert [line.split("  ")[1] for line in lines] == ["incomplete"] * 3
    assert run.completed() == []


@pytest.mark.parametrize("ending", [KeyboardInterrupt, SystemExit, SystemPaused])
def test_a_review_that_is_cut_off_leaves_its_case_open(
    ending: type[BaseException],
    cases: ExperimentCases,
    new_run: Callable[[System], StoredRun],
    make_record: MakeRecord,
    make_scripted: MakeScripted,
) -> None:
    def answer(pull_request: PullRequestMaterial) -> Review:
        if pull_request.changed_files[0].path.endswith("2.py"):
            raise ending
        return Review(make_record(pull_request))

    system = make_scripted(answer)
    run = new_run(system)
    lines: list[str] = []
    with pytest.raises(ending):
        run_cases(run, cases, system, lines.append)
    assert len(lines) == 1
    assert run.kind(ONE) is OutcomeKind.COMPLETED
    assert run.kind(TWO) is None
    assert names_in(run.directory / "outcomes") == [f"{ONE}.json"]
    # The attempt is known, and the case after it was not started.
    assert names_in(run.directory / "attempts") == [f"{ONE}.1", f"{TWO}.1"]
    assert open_run(run.directory) == run


def test_an_error_of_ours_is_not_an_outcome(
    cases: ExperimentCases,
    new_run: Callable[[System], StoredRun],
    system: System,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run = new_run(system)

    def fail(self: object, base_dir: Path, head_dir: Path) -> None:
        raise DataError("the material is gone")

    monkeypatch.setattr(type(cases.cases[0].trees), "write", fail)
    with pytest.raises(DataError, match="the material is gone"):
        run_cases(run, cases, system, silent)
    assert run.kind(ONE) is None
    assert names_in(run.directory / "outcomes") == []


def test_a_review_is_stored_before_its_directories_are_removed(
    cases: ExperimentCases,
    new_run: Callable[[System], StoredRun],
    system: System,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run = new_run(system)
    cleanup = tempfile.TemporaryDirectory[str].cleanup

    def fail(self: tempfile.TemporaryDirectory[str]) -> None:
        cleanup(self)
        raise OSError("cannot remove it")

    monkeypatch.setattr(tempfile.TemporaryDirectory, "cleanup", fail)
    with pytest.raises(OSError, match="cannot remove it"):
        run_cases(run, cases, system, silent)
    assert run.kind(ONE) is OutcomeKind.COMPLETED
    assert open_run(run.directory) == run


def test_cases_are_selected_by_id(cases: ExperimentCases) -> None:
    one, _, three = cases.cases
    assert select_cases(cases, ()) == cases.cases
    assert select_cases(cases, [THREE, ONE, THREE]) == (one, three)
    with pytest.raises(EvalError, match=r"e1 has no case nonsense\\n$"):
        select_cases(cases, [ONE, "nonsense\n"])


def test_the_date_of_a_run_is_the_one_in_utc() -> None:
    before = datetime.now(UTC).date()
    assert before <= utc_today() <= datetime.now(UTC).date()
