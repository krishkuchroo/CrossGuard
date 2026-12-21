"""The reconciler: which open pull request heads get an attempt, and which are left alone."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import replace

import pytest

from crossguard_api.config import AllowlistConfig, RepositoryEntry, ServiceConfig
from crossguard_api.reconciler import reconcile_once
from crossguard_api.runner import AttemptRunner
from crossguard_api.state import AttemptStatus, MemoryStateStore
from crossguard_api.testing import FakeServiceGitHub
from crossguard_pipeline import CHECK_RUN_NAME, EntryPoint, PullRequestRef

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
