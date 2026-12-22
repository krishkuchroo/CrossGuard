"""One holder per lock file. Two locks of one process exclude each other like those of two."""

from __future__ import annotations

import threading
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from crossguard_eval import report
from crossguard_eval.cache import write_atomic
from crossguard_eval.locking import AlreadyRunning, hold_lock
from crossguard_eval.store import runs_of


def test_a_second_holder_is_refused_at_once(tmp_path: Path) -> None:
    path = tmp_path / "results" / ".lock-e1-scripted"
    with hold_lock(path):
        # Twice, because the refusal must not take the lock away from the first.
        for _ in range(2):
            with pytest.raises(AlreadyRunning, match=r"\.lock-e1-scripted$"), hold_lock(path):
                raise AssertionError("two holders")
    # The file stays: a process that waits on a deleted file would hold a lock nobody else sees.
    assert path.is_file()
    with hold_lock(path):
        pass


def test_another_lock_is_not_in_the_way(tmp_path: Path) -> None:
    with hold_lock(tmp_path / ".lock-e1-scripted"), hold_lock(tmp_path / ".lock-e2-scripted"):
        pass


@pytest.mark.parametrize("ending", [ValueError, KeyboardInterrupt])
def test_the_lock_is_free_after_an_exception(tmp_path: Path, ending: type[BaseException]) -> None:
    path = tmp_path / ".lock"
    with pytest.raises(ending), hold_lock(path):
        raise ending
    with hold_lock(path):
        pass


def test_who_waits_gets_the_lock_when_the_first_ends(tmp_path: Path) -> None:
    path = tmp_path / ".lock"
    order: list[str] = []

    def wait() -> None:
        with hold_lock(path, wait=True):
            order.append("second")

    second = threading.Thread(target=wait)
    with hold_lock(path):
        second.start()
        second.join(timeout=0.1)
        assert second.is_alive()
        order.append("first")
    second.join(timeout=10)
    assert order == ["first", "second"]


def test_a_report_is_read_and_written_under_one_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """So of two runs that end together, the one that writes later has read what both stored."""
    steps: list[str] = []

    def locked(step: str, function: Callable[..., Any]) -> Callable[..., Any]:
        def call(*args: Any) -> Any:
            steps.append(step)
            with pytest.raises(AlreadyRunning), hold_lock(tmp_path / ".lock-report"):
                raise AssertionError("another process could write now")
            return function(*args)

        return call

    monkeypatch.setattr(report, "runs_of", locked("read", runs_of))
    monkeypatch.setattr(report, "write_atomic", locked("write", write_atomic))
    report.write_report(tmp_path, date(2026, 1, 2))
    assert steps == ["read", "write", "write"]
    with hold_lock(tmp_path / ".lock-report"):
        pass


def test_a_report_waits_for_the_one_that_is_being_written(tmp_path: Path) -> None:
    day = date(2026, 1, 2)
    writer = threading.Thread(target=report.write_report, args=(tmp_path, day))
    with hold_lock(tmp_path / ".lock-report"):
        writer.start()
        writer.join(timeout=0.1)
        assert writer.is_alive()
        assert not (tmp_path / day.isoformat()).exists()
    writer.join(timeout=10)
    assert (tmp_path / day.isoformat() / "report.md").is_file()
