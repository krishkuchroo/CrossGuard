"""What a fault in one stage does to the review: only that stage is run again, a few times.

The SDK's real workflow instance (``Driver``) decides what runs, and the real activities run on
the seeded fakes. Between them stands ``serve``, in place of the Temporal server: it runs each
scheduled activity again after a failure for as long as the retry policy in the command allows.
That is the server's documented rule, not the server; no Temporal server has ever run this.
"""

from __future__ import annotations

import asyncio
import dataclasses
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import cast

import pytest
from temporalio.exceptions import ApplicationError

from crossguard_api.github_port import GitHubError
from crossguard_api.state import AttemptStatus
from crossguard_contracts import AuditEvent
from crossguard_pipeline import stages
from crossguard_pipeline.ports import LLMError, LLMErrorKind
from crossguard_worker.activities import ReviewActivities
from crossguard_worker.messages import (
    ACTIVITY_QUEUES,
    REVIEW_ORDER,
    STAGE_OUTPUT,
    ReviewWorkflowInput,
    StageResult,
)
from crossguard_worker.refs import ContentStore
from crossguard_worker.testing import SeededReview, seeded_review
from crossguard_worker.workflow import BODY_TIMEOUT

from .test_worker_workflow_driven import Driver, Scheduled, only

MARKER = "marker-7d20c4"

LIMITS = {
    "check_eligibility": 5,
    "scan": 5,
    "manifest_checks": 5,
    "triage": 5,
    "verify": 2,
    "corroborate": 2,
    "request_proof": 2,
    "propose_patch": 2,
    "verify_patch": 5,
    "gate": 5,
    "conclude": 5,
}
"""The ruling: five tries, or two for a stage that calls a model."""

FAULTS: dict[str, Callable[[], Exception]] = {
    "github": lambda: GitHubError(MARKER),
    "scan": lambda: OSError(MARKER),
    "llm": lambda: LLMError(LLMErrorKind.UNAVAILABLE, MARKER),
    "sandbox": lambda: ConnectionError(MARKER),
}
"""Queue key to a fault that says nothing about the commit."""

STAGE_FUNCTIONS = {name: name for name in LIMITS} | {"conclude": "conclude_check_run"}


@pytest.fixture
def seeded(tmp_path: Path) -> SeededReview:
    return seeded_review(tmp_path, marker=MARKER)


class BrokenStore:
    """A content store that fails to keep ``kind`` the first ``times`` times.

    With ``down`` it is out of reach from the first such failure on, also for reading.
    """

    def __init__(self, inner: ContentStore, kind: str, times: int, *, down: bool = False) -> None:
        self._inner = inner
        self._kind = kind
        self._left = times
        self._can_go_down = down
        self._is_down = False

    def put(self, kind: str, body: str) -> str:
        if self._is_down or (kind == self._kind and self._left > 0):
            self._left -= 1
            self._is_down = self._can_go_down
            raise OSError(MARKER)
        return self._inner.put(kind, body)

    def get(self, digest: str) -> str:
        if self._is_down:
            raise OSError(MARKER)
        return self._inner.get(digest)


def break_stage(monkeypatch: pytest.MonkeyPatch, stage: str, times: int) -> list[int]:
    """The pipeline's part of ``stage`` fails the first ``times`` times. Returns its calls."""
    calls: list[int] = []
    real = getattr(stages, STAGE_FUNCTIONS[stage])

    def broken(*args: object, **kwargs: object) -> object:
        calls.append(len(calls) + 1)
        if len(calls) <= times:
            raise FAULTS[ACTIVITY_QUEUES[stage]]()
        return real(*args, **kwargs)

    monkeypatch.setattr(stages, STAGE_FUNCTIONS[stage], broken)
    return calls


def break_storage(seeded: SeededReview, stage: str, times: int, *, down: bool = False) -> None:
    """The result of ``stage`` cannot be stored the first ``times`` times (``down``: ever again,
    and no worker can read the store either)."""
    store = BrokenStore(seeded.store, STAGE_OUTPUT[stage], times, down=down)
    for queue in seeded.activities if down else (ACTIVITY_QUEUES[stage],):
        held = seeded.activities[queue]
        seeded.activities[queue] = ReviewActivities(dataclasses.replace(held.deps, store=store))


def serve(seeded: SeededReview) -> tuple[Counter[str], StageResult]:
    """Run the review to its end; how often each activity ran, and what the workflow answered."""
    pr = seeded.pr
    review = ReviewWorkflowInput(
        pr.run_id,
        pr.repo,
        pr.repo_id,
        pr.pr_number,
        pr.head_sha,
        pr.attempt,
        pr.entry,
        seeded.trigger_ref,
    )
    ran: Counter[str] = Counter()

    def run_once(item: Scheduled) -> StageResult | ApplicationError:
        ran[item.name] += 1
        try:
            method = seeded.activities[ACTIVITY_QUEUES[item.name]].methods()[item.name]
            return method(item.argument)
        except ApplicationError as error:
            return error

    async def run() -> StageResult:
        driver = Driver()
        commands = driver.start(review)
        while commands.completed is None:
            item = only(commands)
            answer = run_once(item)
            while isinstance(answer, ApplicationError):
                assert MARKER not in str(answer)
                final = answer.non_retryable or answer.type in item.final_errors
                if final or ran[item.name] >= item.tries:
                    break
                answer = run_once(item)
            if isinstance(answer, ApplicationError):
                commands = driver.fail(item)
            else:
                commands = driver.answer(item, answer)
        return commands.completed

    return ran, asyncio.run(run())


def events(seeded: SeededReview) -> list[object]:
    found = [AuditEvent.model_validate_json(text) for text in seeded.sink.stored(seeded.run_id)]
    return [event.body.get("stage") for event in found]


def conclusion_of(seeded: SeededReview) -> tuple[str | None, str]:
    """The conclusion and text of the one Check Run, which must have ended."""
    (run,) = seeded.github.check_run_list
    assert run.status == "completed"
    assert seeded.state.in_flight(seeded.pr.repo, seeded.pr.pr_number) == ()
    assert seeded.sink.chain_is_intact()
    return run.conclusion, run.summary or ""


def assert_not_completed(seeded: SeededReview, stage: str) -> None:
    conclusion, summary = conclusion_of(seeded)
    assert conclusion == "failure"
    assert "could not be completed" in summary
    assert "may not be in the pull request" in summary
    assert stage in summary
    assert MARKER not in summary


# ---------------------------------------------------------------- a fault that passes


@pytest.mark.parametrize("where", ["stage", "storage"])
@pytest.mark.parametrize("stage", LIMITS)
def test_a_passing_fault_repeats_that_stage_and_no_other(
    seeded: SeededReview,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stage: str,
    where: str,
) -> None:
    healthy = seeded_review(tmp_path / "healthy", marker=MARKER)
    serve(healthy)
    faults = LIMITS[stage] - 1  # every try but the last one fails
    if where == "stage":
        break_stage(monkeypatch, stage, faults)
    else:
        break_storage(seeded, stage, faults)

    ran, result = serve(seeded)

    assert result.status == "completed"
    assert ran == {name: 1 for name in (*REVIEW_ORDER, "finish")} | {stage: faults + 1}
    assert conclusion_of(seeded) == conclusion_of(healthy)
    assert events(seeded) == events(healthy)  # one event for each stage, also for this one


@pytest.mark.parametrize("nth", range(1, len(REVIEW_ORDER) + 2))
def test_a_state_store_that_fails_once_does_not_end_the_review(
    seeded: SeededReview, monkeypatch: pytest.MonkeyPatch, nth: int
) -> None:
    # every stage asks it whether its attempt still counts, and prepare asks twice
    real = seeded.state.in_flight
    calls: list[str] = []

    def in_flight(repo: str, pr_number: int) -> object:
        calls.append(repo)
        if len(calls) == nth:
            raise OSError(MARKER)
        return real(repo, pr_number)

    monkeypatch.setattr(seeded.state, "in_flight", in_flight)
    ran, result = serve(seeded)
    assert len(calls) >= nth
    assert result.status == "completed"
    assert sorted(ran.values()) == [1] * len(REVIEW_ORDER) + [2]


# ---------------------------------------------------------------- a fault that stays


@pytest.mark.parametrize("stage", LIMITS)
def test_a_lasting_fault_ends_in_one_failed_check_that_does_not_blame_the_commit(
    seeded: SeededReview, monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    calls = break_stage(monkeypatch, stage, 100)

    ran, result = serve(seeded)

    assert result.status == "failed"
    assert len(calls) == LIMITS[stage]
    before = REVIEW_ORDER[: REVIEW_ORDER.index(stage)]
    assert ran == {name: 1 for name in (*before, "abort", "finish")} | {stage: LIMITS[stage]}
    assert_not_completed(seeded, stage)
    assert events(seeded).count(stage) == 0


@pytest.mark.parametrize("stage", LIMITS)
def test_a_store_that_stays_down_ends_in_one_failed_check(seeded: SeededReview, stage: str) -> None:
    break_storage(seeded, stage, 1, down=True)

    ran, result = serve(seeded)

    assert (result.status, ran[stage], ran["abort"]) == ("failed", LIMITS[stage], 1)
    assert_not_completed(seeded, stage)


def test_a_stored_context_that_was_damaged_ends_in_one_failed_check(
    seeded: SeededReview, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = cast("Callable[..., object]", stages.scan)

    def scan_then_damage(*args: object, **kwargs: object) -> object:
        result = real(*args, **kwargs)
        for digest, (kind, body) in list(seeded.blobs.items()):
            if kind == "context":
                seeded.blobs[digest] = (kind, body + " ")
        return result

    monkeypatch.setattr(stages, "scan", scan_then_damage)
    ran, result = serve(seeded)
    assert (result.status, ran["manifest_checks"], ran["abort"]) == ("failed", 1, 1)
    assert_not_completed(seeded, "manifest_checks")


def test_a_result_whose_record_cannot_be_stored_is_not_published(
    seeded: SeededReview, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(_record: object) -> None:
        raise OSError(MARKER)

    monkeypatch.setattr(seeded.state, "save_run_record", full)
    ran, result = serve(seeded)
    assert (result.status, ran["conclude"]) == ("failed", LIMITS["conclude"])
    assert seeded.github.calls.count("conclude_check_run") == 1
    assert_not_completed(seeded, "conclude")


def test_a_fault_that_another_try_cannot_change_is_not_tried_again(
    seeded: SeededReview, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = cast("Callable[..., object]", stages.triage)

    def triage_then_damage(*args: object, **kwargs: object) -> object:
        result = real(*args, **kwargs)
        for digest, (kind, body) in list(seeded.blobs.items()):
            if kind == "eligibility":
                seeded.blobs[digest] = (kind, body + " ")
        return result

    monkeypatch.setattr(stages, "triage", triage_then_damage)
    ran, result = serve(seeded)
    assert (result.status, ran["verify"], ran["triage"]) == ("failed", 1, 1)
    assert_not_completed(seeded, "verify")


@pytest.mark.parametrize("stage", ["verify", "verify_patch"])
def test_a_replaced_attempt_is_not_tried_again(
    seeded: SeededReview, monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    calls: list[str] = []

    def replaced_meanwhile(*_args: object) -> object:
        calls.append(stage)
        seeded.state.end_attempt(seeded.run_id, AttemptStatus.SUPERSEDED)
        raise ConnectionError(MARKER)

    monkeypatch.setattr(stages, stage, replaced_meanwhile)
    _, result = serve(seeded)
    assert calls == [stage]
    assert result.status == "superseded"
    assert conclusion_of(seeded)[0] == "cancelled"


# ---------------------------------------------------------------- the waits


def test_the_waits_give_a_restart_time_and_leave_most_of_the_review() -> None:
    async def run() -> None:
        driver = Driver()
        commands = driver.start()
        while commands.completed is None:
            item = only(commands)
            waits = sum(item.waits)
            if item.name in LIMITS and ACTIVITY_QUEUES[item.name] != "llm":
                assert 60 <= waits <= BODY_TIMEOUT.total_seconds() / 10
            else:
                assert waits <= 15
            commands = driver.complete(item)

    asyncio.run(run())
