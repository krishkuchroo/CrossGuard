"""``prepare`` when tries overlap, are stopped, are refused or fail, and what is left on disk.

Temporal is stood in for by its own ``ActivityEnvironment`` where a stop signal matters: the SDK
raises the signal in this thread the way a worker does. Overlaps are made by calling the other try
from inside a GitHub call of the first. No server, and no real time limit, is involved.
"""

from __future__ import annotations

import dataclasses
import html
import io
import logging
import os
import tarfile
import time
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from temporalio import exceptions as temporal_exceptions
from temporalio.activity import ActivityCancellationDetails
from temporalio.exceptions import ApplicationError
from temporalio.testing import ActivityEnvironment

from crossguard_api.context import attempt_dir
from crossguard_api.github_port import Refusal, ReviewRefusedError
from crossguard_api.state import AttemptStatus
from crossguard_api.tarball import extract_tarball
from crossguard_api.testing import FakeClock
from crossguard_pipeline import stages
from crossguard_worker import codec
from crossguard_worker.activities import MAX_ATTEMPTS, ReviewActivities
from crossguard_worker.checkouts import KEPT_SECONDS, new_checkout, remove_abandoned
from crossguard_worker.context import ContextDescriptor
from crossguard_worker.messages import REFUSED, StageCall, StageResult
from crossguard_worker.refs import ContentStore
from crossguard_worker.testing import SeededReview, run_by_hand, seeded_review
from crossguard_worker.workflow import EXECUTION_TIMEOUT, START_TO_CLOSE

MARKER = "marker-5c07de"
SHUTDOWN = ActivityCancellationDetails(worker_shutdown=True)
TIMED_OUT = ActivityCancellationDetails(timed_out=True)
ASKED_FOR = ActivityCancellationDetails(cancel_requested=True)


@pytest.fixture
def seeded(tmp_path: Path) -> SeededReview:
    return seeded_review(tmp_path, marker=MARKER)


def prepare(seeded: SeededReview) -> StageResult:
    call = StageCall(seeded.run_id, "prepare", {"trigger": seeded.trigger_ref})
    return seeded.activities["github"].prepare(call)


def abort(seeded: SeededReview, answer: StageResult | None = None) -> None:
    """What the workflow does with a refusal, or once ``prepare`` has failed for good."""
    failed = StageResult(seeded.run_id, "prepare", None, "failed")
    seeded.activities["github"].abort(answer or failed)


def finish(seeded: SeededReview, status: str = "completed") -> StageResult:
    closing = StageResult(seeded.run_id, "conclude", None, status)
    return seeded.activities["github"].finish(closing)


def once(seeded: SeededReview, method: str, action: Callable[[], object], *, nth: int = 1) -> None:
    """Run ``action`` inside the ``nth`` GitHub call named ``method``, and never again."""
    seen = 0

    def hook(name: str) -> None:
        nonlocal seen
        if name == method:
            seen += 1
            if seen == nth:
                seeded.github.hook = None
                action()

    seeded.github.hook = hook


def refuse() -> None:
    raise ReviewRefusedError(MARKER, Refusal.TOO_MANY_FILES)


def fail() -> None:
    raise OSError(MARKER)


def error_of(call: Callable[[], object]) -> ApplicationError:
    with pytest.raises(ApplicationError) as caught:
        call()
    return caught.value


def on_disk(seeded: SeededReview) -> list[str]:
    root = seeded.checkouts_root
    return sorted(path.name for path in root.iterdir()) if root.exists() else []


def trees_of(seeded: SeededReview, answer: StageResult) -> Path:
    assert (answer.status, answer.ref is None) == ("completed", False)
    descriptor: ContextDescriptor = codec.load("context", seeded.store.get(answer.ref or ""))
    return seeded.checkouts_root / descriptor.checkout


def assert_complete(root: Path) -> None:
    assert sorted(path.name for path in root.iterdir()) == ["default", "head", "merge_base"]
    assert (root / "head" / "app" / "main.py").read_text() == f"# {MARKER}\n"
    assert (root / "merge_base" / "app" / "main.py").read_text() == "# before\n"
    assert (root / "default" / "README.md").read_text() == "docs\n"


# ---------------------------------------------------------------- overlapping tries


@pytest.mark.parametrize("nth", [1, 2, 3])
@pytest.mark.parametrize("late_end", ["completed", REFUSED, "failed"])
def test_a_late_try_touches_neither_the_trees_nor_the_check_run_of_the_accepted_one(
    seeded: SeededReview, late_end: str, nth: int
) -> None:
    accepted: list[StageResult] = []
    endings = {"completed": lambda: None, REFUSED: refuse, "failed": fail}

    def next_try() -> None:
        accepted.append(prepare(seeded))
        endings[late_end]()

    once(seeded, "download_tree", next_try, nth=nth)
    if late_end == "failed":
        assert not error_of(lambda: prepare(seeded)).non_retryable
    else:
        assert prepare(seeded).status == late_end
    (run,) = seeded.github.check_run_list
    assert run.status == "in_progress"
    assert "conclude_check_run" not in seeded.github.calls
    own = trees_of(seeded, accepted[0])
    assert_complete(own)
    if late_end != "completed":
        assert on_disk(seeded) == [own.name]


def test_a_try_is_not_beaten_by_a_late_one_that_ends_first(seeded: SeededReview) -> None:
    late: list[StageResult] = []
    once(seeded, "download_tree", lambda: late.append(prepare(seeded)), nth=2)
    last = prepare(seeded)
    assert_complete(trees_of(seeded, last))
    assert trees_of(seeded, last) != trees_of(seeded, late[0])
    finish(seeded)
    assert on_disk(seeded) == []


@pytest.mark.parametrize("nth", [1, 2, 3])
@pytest.mark.parametrize("refused", [True, False])
def test_a_late_try_during_finish_changes_nothing_and_leaves_nothing(
    seeded: SeededReview, refused: bool, nth: int
) -> None:
    def the_attempt_ends() -> None:
        prepare(seeded)
        (run,) = seeded.github.check_run_list
        seeded.github.abort_check_run(run.check_run_id, "cancelled", "the accepted result")
        finish(seeded)
        if refused:
            refuse()

    once(seeded, "download_tree", the_attempt_ends, nth=nth)
    assert prepare(seeded).status == (REFUSED if refused else "superseded")
    assert [run.summary for run in seeded.github.check_run_list] == ["the accepted result"]
    assert "conclude_check_run" not in seeded.github.calls
    assert on_disk(seeded) == []


def test_finish_ends_the_attempt_before_it_removes_anything(
    seeded: SeededReview, monkeypatch: pytest.MonkeyPatch
) -> None:
    prepare(seeded)
    in_flight: list[int] = []

    def removing(root: Path, run_id: str) -> None:
        assert (root, run_id) == (seeded.checkouts_root, seeded.run_id)
        in_flight.append(len(seeded.state.in_flight(seeded.pr.repo, seeded.pr.pr_number)))

    monkeypatch.setattr("crossguard_worker.activities.remove_checkouts", removing)
    finish(seeded)
    assert in_flight == [0]


# ---------------------------------------------------------------- stop signals


def environment(limit: float = 120.0) -> ActivityEnvironment:
    env = ActivityEnvironment()
    env.info = dataclasses.replace(
        ActivityEnvironment.default_info(), start_to_close_timeout=timedelta(seconds=limit)
    )
    return env


def stop_here(env: ActivityEnvironment, details: ActivityCancellationDetails) -> None:
    """The SDK's stop signal, raised in this thread."""
    env.cancel(details)
    for _ in range(1000):
        time.sleep(0.001)
    raise AssertionError("the signal did not arrive")


def test_a_stop_during_the_extraction_is_retried_and_blames_nothing(
    seeded: SeededReview, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = tmp_path / "tree.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for name in ("top/a.py", "top/b.py"):
            member = tarfile.TarInfo(name)
            member.size = 1
            tar.addfile(member, io.BytesIO(b"x"))
    env = environment()
    download = seeded.github.download_tree

    def stopped(*_args: object, **_kwargs: object) -> None:
        stop_here(env, SHUTDOWN)

    def extracting(_repo: str, _sha: str, dest: Path) -> Path:
        return extract_tarball(archive, dest)

    monkeypatch.setattr(seeded.github, "download_tree", extracting)
    with monkeypatch.context() as patch:
        patch.setattr(tarfile.TarFile, "extractall", stopped)
        error = error_of(lambda: env.run(prepare, seeded))
    assert (error.type, error.non_retryable) == ("WorkerStopped", False)
    (run,) = seeded.github.in_progress
    assert on_disk(seeded) == []
    monkeypatch.setattr(seeded.github, "download_tree", download)
    assert_complete(trees_of(seeded, prepare(seeded)))
    assert seeded.github.check_run_list == [run]


@pytest.mark.parametrize("then", [refuse, fail, lambda: None])
@pytest.mark.parametrize(
    ("details", "expected"),
    [(SHUTDOWN, "WorkerStopped"), (TIMED_OUT, "TimeLimitPassed"), (ASKED_FOR, None)],
)
def test_what_a_stopped_try_answers_is_dropped(
    seeded: SeededReview,
    details: ActivityCancellationDetails,
    expected: str | None,
    then: Callable[[], None],
) -> None:
    env = environment()

    def swallow() -> None:
        try:
            stop_here(env, details)
        except Exception:
            then()

    once(seeded, "download_tree", swallow)
    if expected is not None:
        error = error_of(lambda: env.run(prepare, seeded))
        assert (error.type, error.non_retryable) == (expected, False)
    else:
        with pytest.raises(temporal_exceptions.CancelledError):
            env.run(prepare, seeded)
    assert "conclude_check_run" not in seeded.github.calls
    finish(seeded)
    assert on_disk(seeded) == []


def test_a_stop_that_a_later_stage_swallows_is_not_its_result(
    seeded: SeededReview, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = prepare(seeded).ref
    assert context is not None
    env = environment()
    scan = stages.scan

    def swallow(*args: object) -> object:
        try:
            stop_here(env, SHUTDOWN)
        except Exception:
            return scan(*args)  # type: ignore[arg-type]

    monkeypatch.setattr(stages, "scan", swallow)
    call = StageCall(seeded.run_id, "scan", {"context": context})
    error = error_of(lambda: env.run(seeded.activities["scan"].scan, call))
    assert (error.type, error.non_retryable) == ("WorkerStopped", False)


# ---------------------------------------------------------------- the time limit


@pytest.mark.parametrize(
    ("method", "seconds", "check_runs"), [("check_runs", 91, 0), ("download_tree", 121, 1)]
)
def test_a_try_past_its_time_limit_publishes_nothing_and_leaves_nothing(
    seeded: SeededReview,
    monkeypatch: pytest.MonkeyPatch,
    method: str,
    seconds: float,
    check_runs: int,
) -> None:
    clock = FakeClock()
    monkeypatch.setattr("crossguard_worker.activities.time", SimpleNamespace(monotonic=clock))
    once(seeded, method, lambda: clock.advance(seconds))
    error = error_of(lambda: environment().run(prepare, seeded))
    assert (error.type, error.non_retryable) == ("TimeLimitPassed", False)
    assert len(seeded.github.check_run_list) == check_runs
    assert seeded.sink.stored(seeded.run_id) == ()
    assert on_disk(seeded) == []
    # positive control: the same try in time
    once(seeded, method, lambda: clock.advance(60))
    assert environment().run(prepare, seeded).status == "completed"


# ---------------------------------------------------------------- refusals and faults


@pytest.mark.parametrize("reason", list(Refusal))
def test_a_refusal_is_one_failed_check_with_its_reason(
    seeded: SeededReview, reason: Refusal
) -> None:
    def refuse_with() -> None:
        raise ReviewRefusedError(MARKER, reason)

    once(seeded, "compare", refuse_with)
    answer = prepare(seeded)
    assert answer.status == REFUSED
    assert [run.status for run in seeded.github.check_run_list] == ["in_progress"]
    abort(seeded, answer)
    abort(seeded, answer)
    assert seeded.github.calls.count("conclude_check_run") == 1
    (run,) = seeded.github.check_run_list
    assert (run.status, run.conclusion) == ("completed", "failure")
    assert run.summary is not None
    assert html.escape(reason.value) in run.summary
    assert MARKER not in run.summary
    assert on_disk(seeded) == []


def test_abort_refuses_a_refusal_without_its_reason_or_of_another_run(
    seeded: SeededReview,
) -> None:
    once(seeded, "compare", refuse)
    answer = prepare(seeded)
    other = dataclasses.replace(answer, run_id=seeded.run_id[:-1] + "2")
    for wrong in (dataclasses.replace(answer, ref=None), other):
        assert error_of(lambda wrong=wrong: abort(seeded, wrong)).type == "StageInputError"
    assert "conclude_check_run" not in seeded.github.calls


def test_a_try_that_fails_leaves_its_check_run_to_the_next_try(seeded: SeededReview) -> None:
    once(seeded, "download_tree", fail, nth=2)
    error = error_of(lambda: prepare(seeded))
    assert (error.type, error.non_retryable) == ("OSError", False)
    assert on_disk(seeded) == []
    (run,) = seeded.github.in_progress
    assert prepare(seeded).status == "completed"
    assert seeded.github.check_run_list == [run]


class FailingStore:
    """A store that cannot keep one kind, to fail ``prepare`` after the trees are there."""

    def __init__(self, inner: ContentStore, kind: str) -> None:
        self._inner = inner
        self._kind = kind

    def put(self, kind: str, body: str) -> str:
        if kind == self._kind:
            raise OSError(f"disk {MARKER}")
        return self._inner.put(kind, body)

    def get(self, digest: str) -> str:
        return self._inner.get(digest)


@pytest.mark.parametrize("kind", ["context", "commit_message"])
def test_a_storage_fault_is_not_the_result_of_the_pull_request(
    seeded: SeededReview, kind: str
) -> None:
    deps = seeded.activities["github"].deps
    broken = ReviewActivities(dataclasses.replace(deps, store=FailingStore(seeded.store, kind)))
    call = StageCall(seeded.run_id, "prepare", {"trigger": seeded.trigger_ref})
    error = error_of(lambda: broken.prepare(call))
    assert (error.type, error.non_retryable) == ("OSError", False)
    assert MARKER not in str(error)
    assert len(seeded.github.in_progress) == 1
    assert on_disk(seeded) == []
    assert prepare(seeded).status == "completed"


def ending(seeded: SeededReview, attempt: int, status: str) -> tuple[str | None, str]:
    """How the Check Run ends when attempt number ``attempt`` ends ``status`` in ``prepare``."""
    pr = dataclasses.replace(seeded.pr, attempt=attempt)
    stages.create_check_run(pr, seeded.github)
    seeded.activities["github"].abort(StageResult(pr.run_id, "prepare", None, status))
    run = seeded.github.check_run_list[-1]
    return run.conclusion, run.summary or ""


def test_the_attempts_end_in_one_failed_check_that_does_not_blame_the_pull_request(
    seeded: SeededReview,
) -> None:
    for attempt in range(1, MAX_ATTEMPTS):
        assert ending(seeded, attempt, "failed")[0] == "cancelled"
        assert ending(seeded, attempt, "timed_out")[0] == "timed_out"
    for status in ("failed", "timed_out"):
        for attempt in (MAX_ATTEMPTS, MAX_ATTEMPTS + 1):
            conclusion, summary = ending(seeded, attempt, status)
            assert conclusion == "failure"
            assert "could not be reviewed" in summary
            assert "The cause is not known and may not be in the pull request" in summary
    # an attempt that a newer one replaced has no result, whatever its number
    assert ending(seeded, MAX_ATTEMPTS, "superseded")[0] == "cancelled"


# ---------------------------------------------------------------- what is left on disk


def test_nothing_is_left_after_a_normal_run(seeded: SeededReview) -> None:
    once(seeded, "download_tree", fail, nth=3)
    error_of(lambda: prepare(seeded))
    run_by_hand(seeded, finish=False)
    assert len(on_disk(seeded)) == 1
    finish(seeded)
    assert on_disk(seeded) == []


def test_a_failed_clean_up_changes_no_result(
    seeded: SeededReview, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(*_args: object, **_kwargs: object) -> None:
        raise PermissionError(MARKER)

    monkeypatch.setattr("crossguard_worker.checkouts.shutil", SimpleNamespace(rmtree=broken))
    once(seeded, "compare", refuse)
    assert prepare(seeded).status == REFUSED
    messages = run_by_hand(seeded)
    assert messages[-1] == StageResult(seeded.run_id, "finish", None, "completed")
    assert seeded.state.in_flight(seeded.pr.repo, seeded.pr.pr_number) == ()
    assert seeded.state.end_attempt(seeded.run_id, AttemptStatus.FAILED) is False
    assert "checkout not removed error=PermissionError" in caplog.text
    assert MARKER not in caplog.text
    assert str(seeded.checkouts_root) not in caplog.text


def test_a_checkout_root_that_cannot_be_listed_changes_no_result(
    seeded: SeededReview, monkeypatch: pytest.MonkeyPatch
) -> None:
    prepare(seeded)

    def broken(_path: Path) -> object:
        raise PermissionError(MARKER)

    monkeypatch.setattr(Path, "iterdir", broken)
    assert finish(seeded).status == "completed"


@pytest.mark.skipif(os.geteuid() == 0, reason="root may remove a read-only directory's files")
def test_one_path_that_cannot_be_removed_does_not_keep_the_others(
    seeded: SeededReview, caplog: pytest.LogCaptureFixture
) -> None:
    root = trees_of(seeded, prepare(seeded))
    locked = root / "head" / "app"
    locked.chmod(0o500)
    try:
        with caplog.at_level(logging.ERROR):
            assert finish(seeded).status == "completed"
        left = {str(path.relative_to(root)) for path in root.rglob("*")}
        assert left == {"head", "head/app", "head/app/main.py"}
        assert "checkout not removed error=PermissionError" in caplog.text
    finally:
        locked.chmod(0o700)


def test_only_old_directories_of_this_shape_are_abandoned(tmp_path: Path) -> None:
    names = {
        "old": new_checkout(tmp_path, "pr:a/b:1:" + "a" * 40 + ":1"),
        "new": new_checkout(tmp_path, "pr:a/b:1:" + "a" * 40 + ":1"),
        "in-process": attempt_dir(tmp_path, "pr:a/b:1:" + "a" * 40 + ":1"),
        "other": tmp_path / "something",
    }
    for kind, path in names.items():
        (path / "head").mkdir(parents=True)
        then = time.time() - KEPT_SECONDS + (60 if kind == "new" else -60)
        os.utime(path, (then, then))
    remove_abandoned(tmp_path)
    assert {kind for kind, path in names.items() if path.exists()} == {
        "new",
        "in-process",
        "other",
    }


def test_nothing_that_can_still_run_is_abandoned() -> None:
    longest = EXECUTION_TIMEOUT + max(START_TO_CLOSE.values())
    assert longest.total_seconds() < KEPT_SECONDS
