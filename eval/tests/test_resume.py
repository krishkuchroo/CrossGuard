"""A run that is stopped anywhere goes on with the same command: no case is lost or repeated."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import NoReturn

import pytest

from crossguard_contracts import RunRecord
from crossguard_eval import cache, cli, store
from crossguard_eval.cache import CacheLayout
from crossguard_eval.cli import main
from crossguard_eval.export import write_file
from crossguard_eval.fetching import EvalContext
from crossguard_eval.material import AddedFile, ExperimentCases
from crossguard_eval.registry import SILENT_CONTROL, make_system
from crossguard_eval.report import Report
from crossguard_eval.scoring.rows import Measure
from crossguard_eval.store import StoredRun
from crossguard_eval.system import PullRequestMaterial, Review, System

type MakeE1Cases = Callable[[Sequence[tuple[int, str, bool, int]]], ExperimentCases]
type MakeRecord = Callable[..., RunRecord]
type MakeScripted = Callable[..., System]
type SuiteTrees = dict[str, dict[str, bytes]]
type Stop = Callable[[], None]
type Step = Callable[[pytest.MonkeyPatch, Reviewer, Stop], None]

ROWS = (
    (1, "cmdi", True, 78),
    (2, "hash", False, 328),
    (3, "hash", True, 328),
    (4, "cmdi", False, 78),
)
ONE, TWO, THREE, FOUR = (f"owasp-bp-benchmarktest0000{number}" for number, *_ in ROWS)
OUTCOME_OF_TWO = f"{TWO}.json"


def number_of(pull_request: PullRequestMaterial) -> int:
    """Which test file the pull request adds."""
    return int(pull_request.changed_files[0].path[-4])


class Reviewer:
    """Completes every case and notes which it was asked, with the attempt."""

    def __init__(self, make_record: MakeRecord) -> None:
        self.asked: list[tuple[int, int]] = []
        self.stop: Stop | None = None
        self._make_record = make_record

    def __call__(self, pull_request: PullRequestMaterial) -> Review:
        number = number_of(pull_request)
        self.asked.append((number, pull_request.attempt))
        if number == 2 and self.stop is not None:
            self.stop()
        return Review(self._make_record(pull_request))

    def attempts_at(self, wanted: int) -> list[int]:
        return [attempt for number, attempt in self.asked if number == wanted]


@pytest.fixture
def reviewer(make_record: MakeRecord) -> Reviewer:
    return Reviewer(make_record)


@pytest.fixture
def temporary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The temporary directory of this process, so that a test sees what its run left there."""
    directory = tmp_path / "temporary"
    directory.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(directory))
    return directory


@pytest.fixture
def start(
    tmp_path: Path,
    temporary: Path,
    reviewer: Reviewer,
    e1_cases: MakeE1Cases,
    make_scripted: MakeScripted,
    monkeypatch: pytest.MonkeyPatch,
) -> Callable[..., int]:
    """Start or continue the run of four cases, always with the same command."""
    cases = e1_cases(ROWS)

    def load(ctx: EvalContext, name: str, suite: str) -> ExperimentCases:
        return cases

    monkeypatch.setattr(cli, "load_experiment", load)
    directories = [
        *("--results-dir", str(tmp_path / "results")),
        *("--cache-dir", str(tmp_path / "cache")),
    ]

    def start(*options: str) -> int:
        systems = {"scripted": lambda: make_scripted(reviewer)}
        command = ["run", "e1", "--system", "scripted", *options, *directories]
        return main(command, systems=systems)

    return start


def the_run(results: Path) -> Path:
    [run_file] = results.glob("*/*/run.json")
    return run_file.parent


def names_in(directory: Path) -> list[str]:
    return sorted(path.name for path in directory.iterdir())


def completed(results: Path) -> tuple[int | None, int | None]:
    """The completed cases of the only run, as its report says it."""
    report = the_run(results).parent / "report.json"
    [run] = Report.model_validate_json(report.read_bytes()).runs
    [row] = [row for row in run.rows if row.measure is Measure.CASES_COMPLETED]
    return row.k, row.n


# --- stopped at each step ------------------------------------------------------------------------
# Each of them puts a stop into the second case, by replacing the function that does the step.


def before_the_attempt(patch: pytest.MonkeyPatch, reviewer: Reviewer, stop: Stop) -> None:
    start_attempt = StoredRun.start_attempt

    def replaced(self: StoredRun, case_id: str) -> int:
        if case_id == TWO:
            stop()
        return start_attempt(self, case_id)

    patch.setattr(StoredRun, "start_attempt", replaced)


def after_the_attempt(patch: pytest.MonkeyPatch, reviewer: Reviewer, stop: Stop) -> None:
    start_attempt = StoredRun.start_attempt

    def replaced(self: StoredRun, case_id: str) -> int:
        number = start_attempt(self, case_id)
        if case_id == TWO:
            stop()
        return number

    patch.setattr(StoredRun, "start_attempt", replaced)


def while_the_material_is_written(
    patch: pytest.MonkeyPatch, reviewer: Reviewer, stop: Stop
) -> None:
    write = AddedFile.write

    def replaced(self: AddedFile, base_dir: Path, head_dir: Path) -> None:
        if self.path.endswith("2.py"):
            write_file(base_dir, "app.py", b"one of the files\n")
            stop()
        write(self, base_dir, head_dir)

    patch.setattr(AddedFile, "write", replaced)


def in_the_review(patch: pytest.MonkeyPatch, reviewer: Reviewer, stop: Stop) -> None:
    patch.setattr(reviewer, "stop", stop)


def before_the_temporary_file(patch: pytest.MonkeyPatch, reviewer: Reviewer, stop: Stop) -> None:
    write_atomic = cache.write_atomic

    def replaced(path: Path, data: bytes) -> None:
        if path.name == OUTCOME_OF_TWO:
            stop()
        write_atomic(path, data)

    patch.setattr(store, "write_atomic", replaced)


def before_the_rename(patch: pytest.MonkeyPatch, reviewer: Reviewer, stop: Stop) -> None:
    replace = Path.replace

    def replaced(self: Path, target: Path) -> Path:
        if target.name == OUTCOME_OF_TWO:
            assert json.loads(self.read_bytes())["case_id"] == TWO
            stop()
        return replace(self, target)

    patch.setattr(Path, "replace", replaced)


def after_the_rename(patch: pytest.MonkeyPatch, reviewer: Reviewer, stop: Stop) -> None:
    flush_dir = cache.flush_dir

    def replaced(path: Path) -> None:
        if (path / OUTCOME_OF_TWO).exists():
            stop()
        flush_dir(path)

    patch.setattr(cache, "flush_dir", replaced)


# With each step: the attempts at the second case that the system sees over both starts, and those
# on record.
STEPS: dict[str, tuple[Step, list[int], list[int]]] = {
    "before-the-attempt": (before_the_attempt, [1], [1]),
    "after-the-attempt": (after_the_attempt, [2], [1, 2]),
    "while-the-material-is-written": (while_the_material_is_written, [2], [1, 2]),
    "in-the-review": (in_the_review, [1, 2], [1, 2]),
    "before-the-temporary-file": (before_the_temporary_file, [1, 2], [1, 2]),
    "before-the-rename": (before_the_rename, [1, 2], [1, 2]),
    # The outcome is there, so the case is finished.
    "after-the-rename": (after_the_rename, [1], [1]),
}
STOPS = [
    (step, ending)
    for step in STEPS
    for ending in (KeyboardInterrupt, OSError)
    # An error in the review is an answer of the system. It has a test of its own.
    if (step, ending) != ("in-the-review", OSError)
]


@pytest.mark.parametrize(("step", "ending"), STOPS)
def test_a_run_that_was_stopped_is_finished_by_the_same_command(
    step: str,
    ending: type[BaseException],
    start: Callable[..., int],
    reviewer: Reviewer,
    tmp_path: Path,
    temporary: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    put_stop, seen, on_record = STEPS[step]
    stops: list[str] = []

    def stop() -> NoReturn:
        stops.append(step)
        raise ending("stopped here")

    with monkeypatch.context() as patch:
        put_stop(patch, reviewer, stop)
        status = start()
    interrupted = ending is KeyboardInterrupt
    assert status == (130 if interrupted else 1)
    said = "interrupted" if interrupted else "stopped here"
    assert capsys.readouterr().err == f"crossguard-eval: {said}\n"
    assert stops == [step]
    # The cases after it were not started.
    assert {number for number, _ in reviewer.asked} <= {1, 2}
    assert names_in(temporary) == []

    assert start() == 0
    assert [reviewer.attempts_at(number) for number in (1, 2, 3, 4)] == [[1], seen, [1], [1]]
    results = tmp_path / "results"
    run = the_run(results)
    assert names_in(run / "attempts") == [
        f"{ONE}.1",
        *(f"{TWO}.{attempt}" for attempt in on_record),
        f"{THREE}.1",
        f"{FOUR}.1",
    ]
    # Nothing is left of the write that was cut off either.
    assert names_in(run / "outcomes") == [f"{case_id}.json" for case_id in (ONE, TWO, THREE, FOUR)]
    outcome = json.loads((run / "outcomes" / OUTCOME_OF_TWO).read_bytes())
    assert outcome["attempt"] == outcome["review"]["record"]["run"]["attempt"] == seen[-1]
    assert completed(results) == (4, 4)
    assert names_in(temporary) == []


def test_an_error_in_the_review_is_an_outcome_and_not_an_interruption(
    start: Callable[..., int], reviewer: Reviewer, tmp_path: Path
) -> None:
    def stop() -> NoReturn:
        raise OSError("the system has no disk")

    reviewer.stop = stop
    assert start() == 1
    assert reviewer.asked == [(1, 1), (2, 1), (3, 1), (4, 1)]
    assert completed(tmp_path / "results") == (3, 4)

    reviewer.stop = None
    reviewer.asked.clear()
    assert start() == 1
    assert reviewer.asked == []
    assert start("--retry-failed") == 0
    assert reviewer.asked == [(2, 2)]
    assert completed(tmp_path / "results") == (4, 4)


def test_a_temporary_file_that_a_killed_process_left_hinders_nothing(
    start: Callable[..., int], reviewer: Reviewer, tmp_path: Path
) -> None:
    def stop() -> NoReturn:
        raise KeyboardInterrupt

    reviewer.stop = stop
    assert start() == 130
    left = the_run(tmp_path / "results") / "outcomes" / ".tmp-abc123"
    left.write_bytes(b'{"format": 1, "case')
    reviewer.stop = None
    assert start() == 0
    assert start() == 0
    assert reviewer.attempts_at(2) == [1, 2]
    assert left.exists()


# --- killed --------------------------------------------------------------------------------------

SCRIPT = '''\
"""Run the silent control, which answers two cases and then hangs in the third."""

import sys
import time
from pathlib import Path

from crossguard_eval.cli import main
from crossguard_eval.registry import make_system

cache, pins, results, marker = sys.argv[1:]


class Hanging:
    def __init__(self):
        self.control = make_system("silent-control")
        self.identity = self.control.identity
        self.answered = 0

    def review(self, pull_request):
        if self.answered == 2:
            Path(marker).touch()
            time.sleep(60)
        self.answered += 1
        return self.control.review(pull_request)


command = ["run", "e1", "--system", "silent-control"]
directories = ["--cache-dir", cache, "--results-dir", results]
sys.exit(main(command + directories, pins_dir=Path(pins), systems={"silent-control": Hanging}))
'''


class CountingControl:
    """The silent control, with a note of what it was asked."""

    def __init__(self) -> None:
        self._control = make_system(SILENT_CONTROL)
        self.identity = self._control.identity
        self.asked: list[tuple[int, int]] = []

    def review(self, pull_request: PullRequestMaterial) -> Review:
        self.asked.append((number_of(pull_request), pull_request.attempt))
        return self._control.review(pull_request)


@pytest.fixture
def suite_trees(suite_trees: SuiteTrees) -> SuiteTrees:
    """The fetched BenchmarkPython has two more cases here."""
    files = suite_trees["owasp-benchmark-python"]
    files["expectedresults-0.1.csv"] += (
        b"BenchmarkTest00003,hash,true,328\nBenchmarkTest00004,cmdi,false,78\n"
    )
    for number in (3, 4):
        files[f"testcode/BenchmarkTest0000{number}.py"] = b"import sys\n"
    return suite_trees


def test_a_killed_run_is_finished_by_the_same_command(
    e1_context: EvalContext,
    layout: CacheLayout,
    tmp_path: Path,
    temporary: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    script, marker = tmp_path / "hanging.py", tmp_path / "marker"
    results, temporary_of_the_other = tmp_path / "results", tmp_path / "temporary-of-the-other"
    script.write_text(SCRIPT)
    temporary_of_the_other.mkdir()
    control = CountingControl()

    def start() -> int:
        return main(
            [
                *("run", "e1", "--system", SILENT_CONTROL),
                *("--cache-dir", str(layout.root), "--results-dir", str(results)),
            ],
            pins_dir=e1_context.pins_dir,
            systems={SILENT_CONTROL: lambda: control},
        )

    arguments = [layout.root, e1_context.pins_dir, results, marker]
    process = subprocess.Popen(
        [sys.executable, "-I", str(script), *map(str, arguments)],
        cwd=tmp_path,
        # A killed process cannot remove the directory of its case.
        env={"PATH": os.environ["PATH"], "TMPDIR": str(temporary_of_the_other)},
        stdout=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 20
        while not marker.exists():
            assert process.poll() is None
            assert time.monotonic() < deadline
            time.sleep(0.01)
        capsys.readouterr()
        assert start() == 1
        assert "another process is running e1 with silent-control" in capsys.readouterr().err
        assert process.poll() is None
    finally:
        process.kill()
        process.wait()
    [left] = temporary_of_the_other.iterdir()
    assert left.name.startswith("review-")
    outcomes = the_run(results) / "outcomes"
    before = {path.name: path.read_bytes() for path in outcomes.iterdir()}
    assert before.keys() == {f"{ONE}.json", f"{TWO}.json"}

    assert start() == 0
    assert control.asked == [(3, 2), (4, 1)]
    assert {name: (outcomes / name).read_bytes() for name in before} == before
    assert completed(results) == (4, 4)
    assert names_in(temporary) == []
