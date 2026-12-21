"""Start an attempt for every open pull request head that has no completed CrossGuard Check Run.

Webhooks can be missed (the tunnel does not queue and the machine sleeps), and a process can
die mid-run. On startup and every few minutes the reconciler lists the open pull requests of
each allowlisted repository and, unless an attempt is in flight, reads every Check Run this App
created on each head SHA. Each one that is not completed is stale and is aborted ``cancelled``.
The newest one decides about the head: a result leaves it alone; no Check Run, or a newest one
that was stale or had been aborted, gets a fresh attempt. An older Check Run never restarts a
head: a re-run on the same head leaves the superseded attempt's behind. "In flight" means held by
this runner: stored attempts it does not hold belong to a dead process and are settled first.

Logs carry counts and exception type names only.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Protocol

from crossguard_pipeline import CHECK_RUN_NAME, PullRequestLocator

from .config import ServiceConfig
from .events import Trigger
from .github_port import ServiceGitHub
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
    """(repository full name, exception type name) for each repository that failed."""


_ABORTED_CONCLUSIONS = frozenset({"cancelled", "timed_out"})


def reconcile_once(
    config: ServiceConfig,
    github: ServiceGitHub,
    state: StateStore,
    runner: Submitter,
) -> ReconcileReport:
    """One pass over every allowlisted repository.

    ``state`` is part of the signature the service wires up; the pass uses it only through
    the runner, which owns attempt bookkeeping.
    """
    del state
    started: list[str] = []
    aborted: list[int] = []
    errors: list[tuple[str, str]] = []
    for repository in config.allowlist.repositories:
        try:
            for pull_request in github.open_pull_requests(repository.full_name):
                runner.settle_orphans(repository.full_name, pull_request.number)
                if runner.active(repository.full_name, pull_request.number):
                    continue
                # every run, not only the latest: a newer attempt's run hides an older one that
                # was left unfinished
                runs = github.check_runs(
                    repository.full_name, pull_request.head_sha, CHECK_RUN_NAME, all_runs=True
                )
                stale = [run for run in runs if run.status != "completed"]
                for run in stale:
                    github.abort_check_run(run.check_run_id, "cancelled", _STALE_SUMMARY)
                    aborted.append(run.check_run_id)
                # an aborted run is not a result: a restart or a superseded attempt that
                # was never replaced would otherwise leave the head without a conclusion.
                # GitHub's ids grow, so the highest one is the newest attempt's
                newest = max(runs, key=lambda run: run.check_run_id, default=None)
                if (
                    newest is None
                    or newest.status != "completed"
                    or newest.conclusion in _ABORTED_CONCLUSIONS
                ):
                    started.append(
                        runner.submit(
                            PullRequestLocator.for_reconciler(
                                repo=repository.full_name,
                                repo_id=repository.id,
                                pr_number=pull_request.number,
                                installation_id=None,
                                head_sha=pull_request.head_sha,
                            )
                        )
                    )
        except Exception as exc:
            errors.append((repository.full_name, type(exc).__name__))
            _LOG.error("reconcile failed repository=%d error=%s", repository.id, type(exc).__name__)
    _LOG.info(
        "reconcile done started=%d aborted=%d errors=%d", len(started), len(aborted), len(errors)
    )
    return ReconcileReport(tuple(started), tuple(aborted), tuple(errors))
