"""The reconciler: which open pull request heads get an attempt, and which are left alone."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from crossguard_api.config import AllowlistConfig, RepositoryEntry, ServiceConfig
from crossguard_api.github_port import CheckRunInfo, GitHubError
from crossguard_api.reconciler import SWEEP_LIMIT, reconcile_once
from crossguard_api.runner import AttemptRunner
from crossguard_api.state import AttemptStatus, MemoryStateStore
from crossguard_api.testing import FakeServiceGitHub
from crossguard_pipeline import (
    CHECK_RUN_NAME,
    EntryPoint,
    PullRequestLocator,
    PullRequestRef,
)

REPO = "example-org/acme-ledger"
OTHER_REPO = "example-org/other"
WAIT = 10.0
RunnerFactory = Callable[..., AttemptRunner]


class EntryRecordingState(MemoryStateStore):
    def __init__(self) -> None:
        super().__init__()
        self.entries: list[EntryPoint] = []

    def begin_attempt(
        self,
        run_id: str,
        repo: str,
        pr_number: int,
        head_sha: str,
        attempt: int,
        entry: EntryPoint,
    ) -> None:
        self.entries.append(entry)
        super().begin_attempt(run_id, repo, pr_number, head_sha, attempt, entry)


def test_an_open_head_without_a_check_run_gets_one_reconciler_attempt(
    make_runner: RunnerFactory, config: ServiceConfig, github: FakeServiceGitHub, pr: PullRequestRef
) -> None:
    state = EntryRecordingState()
    runner = make_runner(state=state)
    report = reconcile_once(config, github, state, runner)
    assert len(report.started) == 1
    assert report.aborted == ()
    assert report.errors == ()
    assert state.entries == [EntryPoint.RECONCILER]
    assert runner.wait(report.started[0], WAIT) is AttemptStatus.COMPLETED
    assert github.in_progress == []


def test_a_head_with_a_completed_check_run_starts_nothing(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    pr: PullRequestRef,
) -> None:
    github.seed_check_run(REPO, pr.head_sha, CHECK_RUN_NAME, "completed", "success")
    report = reconcile_once(config, github, state, make_runner())
    assert report.started == ()
    assert report.aborted == ()


def test_a_stale_in_progress_check_run_is_aborted_and_a_fresh_attempt_starts(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    pr: PullRequestRef,
) -> None:
    stale = github.seed_check_run(REPO, pr.head_sha, CHECK_RUN_NAME, "in_progress")
    state.begin_attempt(
        "dead-run", REPO, pr.pr_number, pr.head_sha, 1, EntryPoint.PULL_REQUEST_EVENT
    )
    runner = make_runner()
    report = reconcile_once(config, github, state, runner)
    assert report.aborted == (stale,)
    assert github.get(stale).status == "completed"
    assert github.get(stale).conclusion == "cancelled"
    assert len(report.started) == 1
    assert runner.wait(report.started[0], WAIT) is AttemptStatus.COMPLETED
    assert github.in_progress == []
    assert state.in_flight(REPO, pr.pr_number) == ()


def test_a_pull_request_with_a_live_attempt_is_left_alone(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    pr: PullRequestRef,
) -> None:
    entered = threading.Event()
    release = threading.Event()
    blocked = [False]

    def hook(method: str) -> None:
        if method == "default_branch" and not blocked[0]:
            blocked[0] = True
            entered.set()
            assert release.wait(WAIT)

    github.hook = hook
    runner = make_runner()
    live = runner.submit(pr)
    assert entered.wait(WAIT)
    report = reconcile_once(config, github, state, runner)
    assert report.started == ()
    assert report.aborted == ()
    # the in-progress Check Run of the live attempt was not touched
    assert len(github.in_progress) == 1
    release.set()
    assert runner.wait(live, WAIT) is AttemptStatus.COMPLETED


def test_one_repository_failing_does_not_stop_the_next(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    pr: PullRequestRef,
) -> None:
    two = config.model_copy(
        update={
            "allowlist": AllowlistConfig(
                installation_ids=frozenset({9001}),
                repositories=(
                    RepositoryEntry(id=5001, full_name=REPO),
                    RepositoryEntry(id=5002, full_name=OTHER_REPO),
                ),
            )
        }
    )
    github.add_pull_request(replace(pr, repo=OTHER_REPO, repo_id=5002, pr_number=3))
    github.fail_on("open_pull_requests", repo=REPO)
    runner = make_runner(config=two)
    report = reconcile_once(two, github, state, runner)
    assert report.errors == ((REPO, "GitHubError"),)
    assert len(report.started) == 1
    assert report.started[0].startswith(f"pr:{OTHER_REPO}:3:")
    assert runner.wait(report.started[0], WAIT) is AttemptStatus.COMPLETED


@pytest.mark.parametrize("conclusion", ["cancelled", "timed_out"])
def test_a_head_whose_latest_check_run_was_aborted_gets_a_fresh_attempt(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    pr: PullRequestRef,
    conclusion: str,
) -> None:
    github.seed_check_run(REPO, pr.head_sha, CHECK_RUN_NAME, "completed", conclusion)
    runner = make_runner()
    report = reconcile_once(config, github, state, runner)
    assert report.aborted == ()
    assert len(report.started) == 1
    assert runner.wait(report.started[0], WAIT) is AttemptStatus.COMPLETED
    assert github.in_progress == []


def test_a_cancelled_older_check_run_does_not_restart_a_head_with_a_newer_result(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    pr: PullRequestRef,
) -> None:
    # what a re-run on the same head leaves: the superseded attempt's run and the new result
    github.seed_check_run(REPO, pr.head_sha, CHECK_RUN_NAME, "completed", "cancelled")
    github.seed_check_run(REPO, pr.head_sha, CHECK_RUN_NAME, "completed", "failure")
    report = reconcile_once(config, github, state, make_runner())
    assert report.started == ()
    assert report.aborted == ()


def test_an_older_unfinished_check_run_behind_a_newer_result_is_aborted_without_a_new_attempt(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    pr: PullRequestRef,
) -> None:
    # a superseded attempt whose workflow was ended before its cleanup ran
    stale = github.seed_check_run(REPO, pr.head_sha, CHECK_RUN_NAME, "in_progress")
    result = github.seed_check_run(REPO, pr.head_sha, CHECK_RUN_NAME, "completed", "success")
    report = reconcile_once(config, github, state, make_runner())
    assert report.aborted == (stale,)
    assert report.started == ()
    assert github.get(stale).conclusion == "cancelled"
    assert github.get(result).conclusion == "success"
    assert github.in_progress == []


OLD_HEAD = "e" * 40


def _begin_older(state: MemoryStateStore, github: FakeServiceGitHub, pr: PullRequestRef) -> int:
    """An attempt on a head the pull request no longer has, with its Check Run left open."""
    older = replace(pr, head_sha=OLD_HEAD)
    state.begin_attempt(
        older.run_id, older.repo, older.pr_number, older.head_sha, older.attempt, older.entry
    )
    return github.create_check_run(older, CHECK_RUN_NAME)


def _later() -> datetime:
    return datetime.now(UTC) + timedelta(hours=1)


def test_a_check_run_left_open_on_a_replaced_head_is_aborted_and_starts_nothing(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    pr: PullRequestRef,
) -> None:
    left_open = _begin_older(state, github, pr)
    state.end_attempt(replace(pr, head_sha=OLD_HEAD).run_id, AttemptStatus.SUPERSEDED)
    github.seed_check_run(REPO, pr.head_sha, CHECK_RUN_NAME, "completed", "success")
    runner = make_runner()
    # too early: the attempt may still be cleaning up after itself
    assert reconcile_once(config, github, state, runner).aborted == ()
    report = reconcile_once(config, github, state, runner, now=_later)
    assert report.aborted == (left_open,)
    assert report.started == ()
    assert github.get(left_open).conclusion == "cancelled"
    assert github.in_progress == []
    # looked at once: the next pass lists only the current head
    before = github.calls.count("check_runs")
    assert reconcile_once(config, github, state, runner, now=_later).aborted == ()
    assert github.calls.count("check_runs") == before + 1


def test_the_attempt_of_a_closed_pull_request_is_settled(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    state: MemoryStateStore,
    pr: PullRequestRef,
) -> None:
    github = FakeServiceGitHub()
    github.add_pull_request(pr, open_=False)
    left_open = _begin_older(state, github, pr)  # its process died: the row is still in flight
    report = reconcile_once(config, github, state, make_runner(github=github), now=_later)
    assert report.aborted == (left_open,)
    assert report.started == ()
    assert state.in_flight(REPO, pr.pr_number) == ()


def test_the_sweep_leaves_a_live_attempt_and_a_foreign_check_run_alone(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    pr: PullRequestRef,
) -> None:
    entered, release = _block_first_review(github)
    runner = make_runner()
    live = runner.submit(pr)
    assert entered.wait(WAIT)
    ended = replace(pr, head_sha=OLD_HEAD)
    state.begin_attempt(
        ended.run_id, ended.repo, ended.pr_number, ended.head_sha, ended.attempt, ended.entry
    )
    state.end_attempt(ended.run_id, AttemptStatus.COMPLETED)
    foreign = github.seed_check_run(REPO, OLD_HEAD, CHECK_RUN_NAME, "in_progress")
    report = reconcile_once(config, github, state, runner, now=_later)
    assert report.aborted == ()
    assert github.get(foreign).status == "in_progress"
    assert len(github.in_progress) == 2
    release.set()
    assert runner.wait(live, WAIT) is AttemptStatus.COMPLETED


def test_a_failed_sweep_is_reported_and_tried_again(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    state: MemoryStateStore,
    pr: PullRequestRef,
) -> None:
    github = FakeServiceGitHub()
    left_open = _begin_older(state, github, pr)
    runner = make_runner(github=github)
    github.fail_on("abort_check_run")
    report = reconcile_once(config, github, state, runner, now=_later)
    assert report.aborted == ()
    assert report.errors == ((REPO, "GitHubError"),)
    github.recover()
    assert reconcile_once(config, github, state, runner, now=_later).aborted == (left_open,)


def _block_first_review(github: FakeServiceGitHub) -> tuple[threading.Event, threading.Event]:
    """The first review stops after creating its Check Run until the second event is set."""
    entered = threading.Event()
    release = threading.Event()

    def hook(method: str) -> None:
        if method == "default_branch" and not entered.is_set():
            entered.set()
            assert release.wait(WAIT)

    github.hook = hook
    return entered, release


@pytest.mark.parametrize("listed", [True, False], ids=["open", "not-listed"])
@pytest.mark.parametrize("has_result", [True, False])
def test_the_live_review_of_another_pull_request_on_the_head_is_left_alone(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    pr: PullRequestRef,
    listed: bool,
    has_result: bool,
) -> None:
    if has_result:
        github.seed_check_run(REPO, pr.head_sha, CHECK_RUN_NAME, "completed", "success", pr.run_id)
    other = replace(pr, pr_number=99)
    github.add_pull_request(other, open_=listed)
    entered, release = _block_first_review(github)
    runner = make_runner()
    live = runner.submit(other)
    assert entered.wait(WAIT)
    (reviewing,) = github.in_progress
    report = reconcile_once(config, github, state, runner)
    assert report.aborted == ()
    assert _numbers(report.started) == ([] if has_result else [str(pr.pr_number)])
    assert github.get(reviewing.check_run_id).status == "in_progress"
    release.set()
    for run_id in (live, *report.started):
        assert runner.wait(run_id, WAIT) is AttemptStatus.COMPLETED


@pytest.mark.parametrize("moved", [False, True], ids=["closed", "moved"])
def test_a_forgotten_review_of_a_pull_request_that_left_the_head_is_ended_and_replaced(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    pr: PullRequestRef,
    moved: bool,
) -> None:
    other = replace(pr, pr_number=99)
    if moved:
        github.add_pull_request(replace(other, head_sha=OLD_HEAD))
        github.seed_check_run(REPO, OLD_HEAD, CHECK_RUN_NAME, "completed", "success")
    github.seed_check_run(REPO, pr.head_sha, CHECK_RUN_NAME, "completed", "success", pr.run_id)
    forgotten = github.create_check_run(other, CHECK_RUN_NAME)  # its process died; no row is left
    runner = make_runner()
    report = reconcile_once(config, github, state, runner)
    assert report.aborted == (forgotten,)
    assert _numbers(report.started) == [str(pr.pr_number)]
    assert runner.wait(report.started[0], WAIT) is AttemptStatus.COMPLETED
    assert github.in_progress == []
    assert reconcile_once(config, github, state, runner).started == ()


class OneBrokenPullRequest(FakeServiceGitHub):
    """Reading pull request ``BROKEN`` always fails (as for a fork that was deleted)."""

    BROKEN = 3

    def pull_request(self, locator: PullRequestLocator, *, attempt: int = 1) -> PullRequestRef:
        if locator.pr_number == self.BROKEN:
            raise GitHubError("injected failure")
        return super().pull_request(locator, attempt=attempt)


def test_one_pull_request_failing_stops_neither_the_next_nor_the_sweep(
    make_runner: RunnerFactory, config: ServiceConfig, state: MemoryStateStore, pr: PullRequestRef
) -> None:
    github = OneBrokenPullRequest()
    github.add_pull_request(replace(pr, pr_number=OneBrokenPullRequest.BROKEN, head_sha="f" * 40))
    github.add_pull_request(pr)
    closed = replace(pr, pr_number=5)
    left_open = _begin_older(state, github, closed)
    runner = make_runner(github=github)
    report = reconcile_once(config, github, state, runner, now=_later)
    assert report.errors == ((REPO, "GitHubError"),)
    assert _numbers(report.started) == [str(pr.pr_number)]
    assert report.aborted == (left_open,)
    assert runner.wait(report.started[0], WAIT) is AttemptStatus.COMPLETED
    assert github.in_progress == []


def _seed_shared_head(github: FakeServiceGitHub, pr: PullRequestRef, conclusion: str) -> None:
    """``pr`` has its result; pull request 99 has a newer, aborted Check Run on the same head."""
    github.seed_check_run(REPO, pr.head_sha, CHECK_RUN_NAME, "completed", "success", pr.run_id)
    other = replace(pr, pr_number=99).run_id
    github.seed_check_run(REPO, pr.head_sha, CHECK_RUN_NAME, "completed", conclusion, other)


def _numbers(run_ids: tuple[str, ...]) -> list[str]:
    return [run_id.split(":")[2] for run_id in run_ids]


@pytest.mark.parametrize("conclusion", ["cancelled", "timed_out"])
def test_an_aborted_check_run_restarts_only_its_own_pull_request_on_a_shared_head(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    pr: PullRequestRef,
    conclusion: str,
) -> None:
    github.add_pull_request(replace(pr, pr_number=99))
    _seed_shared_head(github, pr, conclusion)
    runner = make_runner()
    report = reconcile_once(config, github, state, runner)
    assert _numbers(report.started) == ["99"]
    assert runner.wait(report.started[0], WAIT) is AttemptStatus.COMPLETED


@pytest.mark.parametrize("conclusion", ["cancelled", "timed_out"])
@pytest.mark.parametrize("moved", [False, True], ids=["closed", "moved"])
def test_an_aborted_check_run_of_a_pull_request_that_left_the_head_is_replaced(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    pr: PullRequestRef,
    moved: bool,
    conclusion: str,
) -> None:
    if moved:
        github.add_pull_request(replace(pr, pr_number=99, head_sha=OLD_HEAD))
        github.seed_check_run(REPO, OLD_HEAD, CHECK_RUN_NAME, "completed", "success")
    _seed_shared_head(github, pr, conclusion)
    runner = make_runner()
    report = reconcile_once(config, github, state, runner)
    assert _numbers(report.started) == [str(pr.pr_number)]
    assert runner.wait(report.started[0], WAIT) is AttemptStatus.COMPLETED
    assert reconcile_once(config, github, state, runner).started == ()  # once, not for ever


def test_the_sweep_finds_a_check_run_behind_a_newer_one_on_the_replaced_head(
    make_runner: RunnerFactory, config: ServiceConfig, state: MemoryStateStore, pr: PullRequestRef
) -> None:
    github = FakeServiceGitHub()
    left_open = _begin_older(state, github, pr)
    github.seed_check_run(REPO, OLD_HEAD, CHECK_RUN_NAME, "completed", "success")
    report = reconcile_once(config, github, state, make_runner(github=github), now=_later)
    assert report.aborted == (left_open,)


# ---------------------------------------------------------------- known gaps


@pytest.mark.xfail(
    strict=True,
    reason="known gap: a stored attempt is looked at once, so a Check Run created after that "
    "stays open on a replaced head until GitHub marks it stale",
)
def test_a_check_run_created_after_the_attempt_was_swept_is_ended(
    make_runner: RunnerFactory, config: ServiceConfig, state: MemoryStateStore, pr: PullRequestRef
) -> None:
    github = FakeServiceGitHub()
    older = replace(pr, head_sha=OLD_HEAD)
    state.begin_attempt(
        older.run_id, older.repo, older.pr_number, older.head_sha, older.attempt, older.entry
    )
    runner = make_runner(github=github)
    reconcile_once(config, github, state, runner, now=_later)
    github.create_check_run(older, CHECK_RUN_NAME)
    reconcile_once(config, github, state, runner, now=_later)
    assert github.in_progress == []


class OnlyOldHeadAnswers(FakeServiceGitHub):
    def check_runs(
        self, repo: str, head_sha: str, name: str, *, all_runs: bool = False
    ) -> tuple[CheckRunInfo, ...]:
        if head_sha != OLD_HEAD:
            raise GitHubError("injected failure")
        return super().check_runs(repo, head_sha, name, all_runs=all_runs)


@pytest.mark.xfail(
    strict=True,
    reason="known gap: a pass looks at 20 stored attempts, oldest first, so 20 that always fail "
    "hold up the rest until they are 14 days old",
)
def test_attempts_that_always_fail_do_not_hold_up_the_sweep(
    make_runner: RunnerFactory, config: ServiceConfig, state: MemoryStateStore, pr: PullRequestRef
) -> None:
    github = OnlyOldHeadAnswers()
    for number in range(SWEEP_LIMIT):
        failing = replace(pr, head_sha=f"{number:040x}")
        state.begin_attempt(
            failing.run_id, REPO, failing.pr_number, failing.head_sha, 1, failing.entry
        )
    _begin_older(state, github, pr)
    runner = make_runner(github=github)
    for _ in range(3):
        reconcile_once(config, github, state, runner, now=_later)
    assert github.in_progress == []


@pytest.mark.xfail(
    strict=True,
    reason="known gap: a repository whose open pull requests cannot be listed is not swept",
)
def test_a_failing_listing_does_not_skip_the_sweep(
    make_runner: RunnerFactory, config: ServiceConfig, state: MemoryStateStore, pr: PullRequestRef
) -> None:
    github = FakeServiceGitHub()
    _begin_older(state, github, pr)
    github.fail_on("open_pull_requests")
    reconcile_once(config, github, state, make_runner(github=github), now=_later)
    assert github.in_progress == []


@pytest.mark.xfail(
    strict=True,
    reason="known gap: Check Runs belong to a commit, so the result of another pull request on "
    "the same head counts for this one",
)
def test_another_pull_requests_result_does_not_count_for_this_one(
    make_runner: RunnerFactory,
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    pr: PullRequestRef,
) -> None:
    other = replace(pr, pr_number=99)
    github.add_pull_request(other)
    github.seed_check_run(REPO, pr.head_sha, CHECK_RUN_NAME, "completed", "success", other.run_id)
    assert len(reconcile_once(config, github, state, make_runner()).started) == 1


@pytest.mark.xfail(
    strict=True,
    reason="known gap: an aborted Check Run is left to its own pull request while that one is open "
    "on the head, so if its attempts can never start, the other one is not restarted either",
)
def test_an_aborted_check_run_whose_pull_request_cannot_start_is_replaced_by_the_other(
    make_runner: RunnerFactory, config: ServiceConfig, state: MemoryStateStore, pr: PullRequestRef
) -> None:
    github = OneBrokenPullRequest()
    github.add_pull_request(pr)
    other = replace(pr, pr_number=OneBrokenPullRequest.BROKEN)
    github.add_pull_request(other)
    github.seed_check_run(REPO, pr.head_sha, CHECK_RUN_NAME, "completed", "success", pr.run_id)
    github.seed_check_run(REPO, pr.head_sha, CHECK_RUN_NAME, "completed", "cancelled", other.run_id)
    report = reconcile_once(config, github, state, make_runner(github=github))
    assert _numbers(report.started) == [str(pr.pr_number)]
