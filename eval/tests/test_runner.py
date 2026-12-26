"""The loop over the cases: one question per open case, and what each way of ending leaves."""

from __future__ import annotations

import json
import tempfile
import threading
import time
from asyncio import CancelledError
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import UTC, date, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Disposition,
    Provider,
    RunRecord,
    VerdictEnvelope,
)
from crossguard_eval.errors import DataError, EvalError
from crossguard_eval.git import SignalExit
from crossguard_eval.material import ExperimentCases
from crossguard_eval.records import RecordRefused
from crossguard_eval.runner import run_cases, select_cases, text_of, utc_today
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
type MakeEnvelope = Callable[..., VerdictEnvelope]
type MakeRecord = Callable[..., RunRecord]
type MakeScripted = Callable[..., System]
type Answer = Callable[[RunRecord], Any]

ROWS = ((1, "cmdi", True, 78), (2, "hash", False, 328), (3, "hash", True, 328))
ONE, TWO, THREE = (f"owasp-bp-benchmarktest0000{number}" for number in (1, 2, 3))
ONE_FILE = "BenchmarkTest00001"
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

    # Also not when it is asked for: nobody can repeat a case until it comes out right.
    for again in ([], [ONE, TWO, THREE]):
        run_cases(stored, cases, system, lines.append, again=again)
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


class Silent(Exception):
    """Even its message cannot be asked for."""

    def __str__(self) -> str:
        raise RuntimeError("no message")


class WiderRecord(RunRecord):
    more: str = "more"


def raising(error: BaseException) -> Answer:
    def answer(record: RunRecord) -> Review:
        raise error

    return answer


def with_parts(**parts: object) -> Answer:
    """The record with these values, which nothing has validated."""
    return lambda record: Review(record.model_copy(update=parts))


SCAN = StageUsage(stage="scan")
# In a file each of them has a line of its own. That makes the file too large, and nothing else.
MANY_NAMES = ["abcdefghij"] * 900_000

# What the system does with one case, and the failure that is stored for it.
UNUSABLE: dict[str, tuple[Answer, str, str]] = {
    "cancelled": (raising(CancelledError("cut")), "CancelledError", "cut"),
    "exit-0": (raising(SystemExit(0)), "SystemExit", "0"),
    "exit-with-text": (raising(SystemExit("gone\n")), "SystemExit", r"gone\n"),
    "no-message": (raising(Silent()), "Silent", "cannot be read"),
    "os-error": (raising(OSError("disk")), "OSError", "disk"),
    "none": (lambda record: None, "NotStorable", "not a review"),
    "other-object": (
        lambda record: SimpleNamespace(record=record, usage=()),
        "NotStorable",
        "not a review",
    ),
    "no-record": (lambda record: Review(cast("Any", None)), "NotStorable", "not a run record"),
    "record-as-dict": (
        lambda record: Review(cast("Any", record.model_dump())),
        "NotStorable",
        "not a run record",
    ),
    "lone-surrogate": (
        with_parts(files_not_analysed=["zzz\ud800.js"]),
        "NotStorable",
        "cannot be written",
    ),
    "fields-missing": (
        lambda record: Review(RunRecord.model_construct(run=record.run)),
        "NotStorable",
        "cannot be written",
    ),
    "wrong-type": (with_parts(ungrounded_count="zzz"), "NotStorable", "cannot be written"),
    "against-the-contract": (with_parts(ungrounded_count=-1), "NotStorable", "ungrounded_count"),
    "field-lost": (
        lambda record: Review(WiderRecord.model_validate(record.model_dump())),
        "NotStorable",
        "not the same",
    ),
    "stage-twice": (
        lambda record: Review(record, (SCAN, SCAN)),
        "NotStorable",
        "cannot be written",
    ),
    "too-large": (with_parts(files_not_analysed=MANY_NAMES), "NotStorable", "over the limit"),
}


@pytest.mark.parametrize("name", UNUSABLE)
def test_an_answer_that_cannot_be_used_costs_one_case(
    name: str,
    cases: ExperimentCases,
    new_run: Callable[[System], StoredRun],
    make_record: MakeRecord,
    make_scripted: MakeScripted,
    capfd: pytest.CaptureFixture[str],
    recwarn: pytest.WarningsRecorder,
) -> None:
    answer, error, said = UNUSABLE[name]

    def review(pull_request: PullRequestMaterial) -> Any:
        record = make_record(pull_request)
        broken = pull_request.changed_files[0].path.endswith("2.py")
        return answer(record) if broken else Review(record)

    system = make_scripted(review)
    run = new_run(system)
    run_cases(run, cases, system, silent)
    assert [run.kind(case_id) for case_id in (ONE, TWO, THREE)] == [
        OutcomeKind.COMPLETED,
        OutcomeKind.FAILED,
        OutcomeKind.COMPLETED,
    ]
    failure = run.outcomes[TWO].failure
    assert failure is not None
    assert failure.error == error
    assert said in failure.message
    assert "zzz" not in failure.message
    # A later start can read all of it.
    assert open_run(run.directory) == run
    # A warning would be text of the system on the terminal.
    assert capfd.readouterr() == ("", "")
    assert list(recwarn) == []


def test_a_record_of_another_provider_ends_the_run(
    cases: ExperimentCases,
    new_run: Callable[[System], StoredRun],
    make_record: MakeRecord,
    make_envelope: MakeEnvelope,
    make_scripted: MakeScripted,
) -> None:
    asked: list[str] = []

    def answer(pull_request: PullRequestMaterial) -> Review:
        asked.append(pull_request.changed_files[0].path)
        envelope = make_envelope(["some:0"], {"some:0": Disposition.TRUE_POSITIVE})
        if len(asked) == 2:
            # The system fell back without saying so.
            envelope = envelope.model_copy(update={"provider": Provider.ANTHROPIC_API})
        return Review(make_record(pull_request, envelopes=[envelope]))

    model = ModelIdentity(
        provider=Provider.OLLAMA, model_id="example-model-1", prompt_version="verifier-0"
    )
    system = make_scripted(answer, model=model)
    run = new_run(system)
    lines: list[str] = []
    with pytest.raises(RecordRefused, match=rf"^{TWO}: .*provider anthropic_api, not ollama"):
        run_cases(run, cases, system, lines.append)
    assert [run.kind(case_id) for case_id in (ONE, TWO, THREE)] == [
        OutcomeKind.COMPLETED,
        None,
        None,
    ]
    assert len(asked) == 2
    assert len(lines) == 1
    assert names_in(run.directory / "outcomes") == [f"{ONE}.json"]
    assert names_in(run.directory / "attempts") == [f"{ONE}.1", f"{TWO}.1"]
    assert open_run(run.directory) == run


def side_by_side(run: StoredRun, jobs: int = 3) -> StoredRun:
    return replace(run, description=run.description.model_copy(update={"jobs": jobs}))


def test_reviews_run_side_by_side_and_each_answer_stays_with_its_case(
    cases: ExperimentCases,
    new_run: Callable[[System], StoredRun],
    make_record: MakeRecord,
    make_scripted: MakeScripted,
) -> None:
    together = threading.Barrier(3, timeout=20)

    def answer(pull_request: PullRequestMaterial) -> Review:
        # Nobody gets on before all three are here, so one after the other would fail.
        together.wait()
        return Review(make_record(pull_request))

    system = make_scripted(answer)
    run = side_by_side(new_run(system))
    lines: list[str] = []
    run_cases(run, cases, system, lines.append)
    assert len(lines) == 3
    assert [each.review.record.run.pr_number for each in run.completed()] == [
        planned.number for planned in cases.cases
    ]
    assert open_run(run.directory).outcomes == run.outcomes


def test_a_pause_lets_the_reviews_beside_it_end_and_starts_no_other(
    cases: ExperimentCases,
    new_run: Callable[[System], StoredRun],
    make_record: MakeRecord,
    make_scripted: MakeScripted,
) -> None:
    together, paused = threading.Barrier(2, timeout=20), threading.Event()

    def answer(pull_request: PullRequestMaterial) -> Review:
        together.wait()
        if ONE_FILE in pull_request.changed_files[0].path:
            paused.set()
            raise SystemPaused("the limit is reached")
        assert paused.wait(20)
        time.sleep(0.2)
        return Review(make_record(pull_request))

    system = make_scripted(answer)
    run = side_by_side(new_run(system), jobs=2)
    with pytest.raises(SystemPaused):
        run_cases(run, cases, system, silent)
    assert [run.kind(each) for each in (ONE, TWO, THREE)] == [None, OutcomeKind.COMPLETED, None]
    assert names_in(run.directory / "attempts") == [f"{ONE}.1", f"{TWO}.1"]


def test_a_refused_record_stops_the_reviews_beside_it_without_storing_them(
    cases: ExperimentCases,
    new_run: Callable[[System], StoredRun],
    make_record: MakeRecord,
    make_scripted: MakeScripted,
) -> None:
    together, refused = threading.Barrier(2, timeout=20), threading.Event()

    def answer(pull_request: PullRequestMaterial) -> Review:
        together.wait()
        if ONE_FILE in pull_request.changed_files[0].path:
            refused.set()
            raise RecordRefused("another model answered")
        assert refused.wait(20)
        time.sleep(0.5)
        return Review(make_record(pull_request))

    system = make_scripted(answer)
    run = side_by_side(new_run(system), jobs=2)
    with pytest.raises(RecordRefused, match=rf"^{ONE}: another model answered"):
        run_cases(run, cases, system, silent)
    assert run.outcomes == {}
    assert names_in(run.directory / "outcomes") == []


def test_the_text_of_an_exception_is_read_with_care() -> None:
    assert text_of(ValueError("a\n\x1b[2J")) == r"a\n\x1b[2J"
    assert len(text_of(ValueError("x" * 10_000))) < 210
    assert text_of(SystemPaused()) == ""
    assert text_of(Silent()) == "its message cannot be read"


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


@pytest.mark.parametrize("ending", [KeyboardInterrupt, SignalExit, SystemPaused])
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
