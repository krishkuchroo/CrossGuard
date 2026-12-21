"""Start an attempt for every open pull request head that has no completed CrossGuard Check Run.

Webhooks can be missed (the tunnel does not queue and the machine sleeps), and a process can
die mid-run. On startup and every few minutes the reconciler lists the open pull requests of
each allowlisted repository and, unless an attempt is in flight, reads every Check Run this App
created on each head SHA. Each one that is not completed is stale and is aborted ``cancelled``.
The newest one decides about the head: a result leaves it alone; no Check Run, or a newest one
that was stale or had been aborted, gets a fresh attempt. An older Check Run never restarts a
head: a re-run on the same head leaves the superseded attempt's behind. ``_counts`` says when a
Check Run of another pull request on the same head is considered. "In flight" means held by
this runner: stored attempts it does not hold belong to a dead process and are settled first.

That pass sees only current heads of open pull requests. An attempt whose cleanup failed or never
ran can leave its Check Run open on a head that was since replaced, or on a closed pull request.
So each stored attempt is also looked at once, ``SWEEP_AFTER`` its start, on its own head SHA: the
unfinished Check Run that carries its run id is aborted, and nothing is started for it. With the
in-memory state store a restart forgets the attempts, and with them what they left open.

Logs carry counts and exception type names only.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from crossguard_pipeline import CHECK_RUN_NAME, PullRequestLocator

from .config import RepositoryEntry, ServiceConfig
from .events import Trigger
from .github_port import CheckRunInfo, OpenPullRequest, ServiceGitHub
from .state import StateStore

_LOG = logging.getLogger("crossguard_api.reconciler")


class Submitter(Protocol):
    """What the reconciler and the receiver need from a driver: ``AttemptRunner`` or Temporal."""

    def submit(self, trigger: Trigger) -> str: ...

    def active(self, repo: str, pr_number: int) -> tuple[str, ...]: ...

    def settle_orphans(self, repo: str, pr_number: int) -> int: ...

    def shutdown(self, *, supersede_running: bool) -> None: ...


_STALE_SUMMARY = "CrossGuard stopped this run: the process that started it is gone."


@dataclass(frozen=True)
class ReconcileReport:
    started: tuple[str, ...]
    """Run ids of the attempts started."""
    aborted: tuple[int, ...]
    """Ids of the stale Check Runs aborted."""
    errors: tuple[tuple[str, str], ...]
    """(repository full name, exception type name) for each listing, pull request or stored
    attempt that failed."""


_ABORTED_CONCLUSIONS = frozenset({"cancelled", "timed_out"})

SWEEP_AFTER = timedelta(minutes=30)
"""Longer than the Temporal driver lets an attempt run, so it can create no Check Run any more."""
SWEEP_UNTIL = timedelta(days=14)
"""GitHub itself marks a Check Run ``stale`` once it was incomplete for this long."""
SWEEP_LIMIT = 20
"""Attempts looked at per repository and pass; the rest wait for the next pass."""


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _is_result(run: CheckRunInfo) -> bool:
    """Completed with a conclusion of its own.

    An aborted run is not a result: a restart or a superseded attempt that was never replaced
    would otherwise leave the head without a conclusion.
    """
    return run.status == "completed" and run.conclusion not in _ABORTED_CONCLUSIONS


def _other_pull_request(run: CheckRunInfo, pr_number: int) -> int | None:
    """The pull request ``external_id`` names (a run id is ``pr:repo:number:sha:attempt``), if it
    is not ``pr_number``."""
    parts = (run.external_id or "").split(":")
    if len(parts) != 5 or parts[0] != "pr" or not parts[2].isdecimal():
        return None
    number = int(parts[2])
    return None if number == pr_number else number


def _counts(
    run: CheckRunInfo, repo: str, pr_number: int, on_head: frozenset[int], runner: Submitter
) -> bool:
    """Whether ``run`` is looked at for pull request ``pr_number``; ``on_head`` holds the numbers
    of every open pull request on this head.

    Its own runs, those that name no pull request and any result count. A run without a result
    that names another pull request is left to that one's own turn while it is open on this head:
    if it decided here, the two would restart each other without end. Once that pull request has
    left the head nothing else would replace the run, so it counts, unless its attempt is still
    running.
    """
    other = _other_pull_request(run, pr_number)
    if other is None or _is_result(run):
        return True
    if other in on_head:
        return False
    return run.status == "completed" or run.external_id not in runner.active(repo, other)


def reconcile_once(
    config: ServiceConfig,
    github: ServiceGitHub,
    state: StateStore,
    runner: Submitter,
    *,
    now: Callable[[], datetime] = _utc_now,
) -> ReconcileReport:
    """One pass over every allowlisted repository.

    The runner owns attempt bookkeeping; ``state`` is read here only for the attempts to sweep.
    """
    started: list[str] = []
    aborted: list[int] = []
    errors: list[tuple[str, str]] = []

    def failed(repository: RepositoryEntry, exc: Exception) -> None:
        errors.append((repository.full_name, type(exc).__name__))
        _LOG.error("reconcile failed repository=%d error=%s", repository.id, type(exc).__name__)

    for repository in config.allowlist.repositories:
        try:
            pull_requests = github.open_pull_requests(repository.full_name)
        except Exception as exc:
            failed(repository, exc)
            continue
        # one pull request that keeps failing must stop neither the others nor the sweep
        for pull_request in pull_requests:
            on_head = frozenset(
                other.number for other in pull_requests if other.head_sha == pull_request.head_sha
            )
            try:
                _reconcile_head(repository, pull_request, on_head, github, runner, started, aborted)
            except Exception as exc:
                failed(repository, exc)
        try:
            _sweep(repository.full_name, github, state, runner, now(), aborted, errors)
        except Exception as exc:
            failed(repository, exc)
    _LOG.info(
        "reconcile done started=%d aborted=%d errors=%d", len(started), len(aborted), len(errors)
    )
    return ReconcileReport(tuple(started), tuple(aborted), tuple(errors))


def _reconcile_head(
    repository: RepositoryEntry,
    pull_request: OpenPullRequest,
    on_head: frozenset[int],
    github: ServiceGitHub,
    runner: Submitter,
    started: list[str],
    aborted: list[int],
) -> None:
    """Abort what is stale on the head of one open pull request and start an attempt if needed."""
    repo, number, head_sha = repository.full_name, pull_request.number, pull_request.head_sha
    runner.settle_orphans(repo, number)
    if runner.active(repo, number):
        return
    # every run, not only the latest: a newer attempt's run hides an older one that was left
    # unfinished
    runs = [
        run
        for run in github.check_runs(repo, head_sha, CHECK_RUN_NAME, all_runs=True)
        if _counts(run, repo, number, on_head, runner)
    ]
    for run in runs:
        if run.status != "completed":
            github.abort_check_run(run.check_run_id, "cancelled", _STALE_SUMMARY)
            aborted.append(run.check_run_id)
    # GitHub's ids grow, so the highest one is the newest attempt's
    newest = max(runs, key=lambda run: run.check_run_id, default=None)
    if newest is None or not _is_result(newest):
        started.append(
            runner.submit(
                PullRequestLocator.for_reconciler(
                    repo=repo,
                    repo_id=repository.id,
                    pr_number=number,
                    installation_id=None,
                    head_sha=head_sha,
                )
            )
        )


def _sweep(
    repo: str,
    github: ServiceGitHub,
    state: StateStore,
    runner: Submitter,
    now: datetime,
    aborted: list[int],
    errors: list[tuple[str, str]],
) -> None:
    """Abort what stored attempts left open on their own heads; see the module docstring.

    An attempt that fails here is not marked, so a later pass tries it again.
    """
    rows = state.attempts_to_sweep(
        repo, begun_after=now - SWEEP_UNTIL, begun_before=now - SWEEP_AFTER, limit=SWEEP_LIMIT
    )
    for row in rows:
        try:
            runner.settle_orphans(repo, row.pr_number)
            if row.run_id in runner.active(repo, row.pr_number):
                continue
            for run in github.check_runs(repo, row.head_sha, CHECK_RUN_NAME, all_runs=True):
                if run.status != "completed" and run.external_id == row.run_id:
                    github.abort_check_run(run.check_run_id, "cancelled", _STALE_SUMMARY)
                    aborted.append(run.check_run_id)
            state.mark_swept(row.run_id)
        except Exception as exc:
            errors.append((repo, type(exc).__name__))
            _LOG.error("sweep failed error=%s", type(exc).__name__)
