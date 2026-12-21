"""The Temporal-backed submitter: the ``AttemptRunner.submit`` contract over ``PRReviewWorkflow``.

NEVER EXECUTED AGAINST A TEMPORAL SERVER. It is tested against a fake client only
(``testing.FakeWorkflowClient``) and against a recording stub of the SDK client.

``submit(trigger)`` resolves a locator through the GitHub client, allocates the attempt number
from the state store, asks every in-flight workflow of the same pull request to cancel (an
attempt whose workflow is not running is ended ``superseded`` at once), records the new attempt,
stores the trigger as a content blob and starts the workflow with id = run id. The workflow input
holds ids and digests only; the id is rejected when it was ever used (the reuse policy rejects
duplicates and the conflict policy fails), so a repeated submit of one attempt cannot start a
second run.

``submit``, ``active`` and ``settle_orphans`` take one lock, so the reconciler cannot see an
attempt that ``submit`` has begun but whose workflow is not started yet.

The SDK client is asynchronous and the API is not: a ``LoopThread`` runs the client's coroutines
on a private event loop.

Stated residual: a cancelled attempt's activities may still write one last Check Run update
(``abort`` and ``conclude`` are idempotent but a straggler can conclude its own old Check Run).
"""

from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import Coroutine
from dataclasses import replace
from datetime import timedelta
from typing import TYPE_CHECKING, Any, Protocol, TypeVar

from temporalio.client import WorkflowExecutionStatus
from temporalio.common import WorkflowIDConflictPolicy, WorkflowIDReusePolicy
from temporalio.exceptions import WorkflowAlreadyStartedError
from temporalio.service import RPCError, RPCStatusCode

from crossguard_api.events import Trigger
from crossguard_api.github_port import ServiceGitHub
from crossguard_api.state import AttemptStatus, StateStore
from crossguard_pipeline import PullRequestLocator

from . import codec
from .messages import QUEUE_NAMES, WORKFLOW_NAME, ReviewWorkflowInput
from .refs import ContentStore
from .workflow import EXECUTION_TIMEOUT

if TYPE_CHECKING:
    from temporalio.client import Client

_LOG = logging.getLogger("crossguard_worker.submitter")
_T = TypeVar("_T")


class DuplicateRun(Exception):
    """A workflow with this id was already started."""


class WorkflowClient(Protocol):
    """What the submitter needs from Temporal; the workflow id is always the run id."""

    async def start_review(
        self, review: ReviewWorkflowInput, *, task_queue: str, execution_timeout: timedelta
    ) -> None: ...

    async def cancel(self, workflow_id: str) -> None: ...

    async def is_running(self, workflow_id: str) -> bool: ...


class TemporalWorkflowClient:
    """A ``WorkflowClient`` over the SDK's ``Client``."""

    def __init__(self, client: Client) -> None:
        self._client = client

    async def start_review(
        self, review: ReviewWorkflowInput, *, task_queue: str, execution_timeout: timedelta
    ) -> None:
        try:
            await self._client.start_workflow(
                WORKFLOW_NAME,
                review,
                id=review.run_id,
                task_queue=task_queue,
                execution_timeout=execution_timeout,
                id_reuse_policy=WorkflowIDReusePolicy.REJECT_DUPLICATE,
                id_conflict_policy=WorkflowIDConflictPolicy.FAIL,
            )
        except WorkflowAlreadyStartedError:
            raise DuplicateRun("a workflow with this run id was already started") from None

    async def cancel(self, workflow_id: str) -> None:
        try:
            await self._client.get_workflow_handle(workflow_id).cancel()
        except RPCError as exc:
            if exc.status != RPCStatusCode.NOT_FOUND:
                raise

    async def is_running(self, workflow_id: str) -> bool:
        try:
            description = await self._client.get_workflow_handle(workflow_id).describe()
        except RPCError as exc:
            if exc.status == RPCStatusCode.NOT_FOUND:
                return False
            raise
        return description.status == WorkflowExecutionStatus.RUNNING


class LoopThread:
    """A daemon thread with its own event loop; ``call`` runs a coroutine on it and waits."""

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._serve, name="crossguard-temporal-loop", daemon=True
        )
        self._thread.start()

    def _serve(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def call(self, coro: Coroutine[Any, Any, _T], timeout: float = 30.0) -> _T:
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result(timeout=timeout)

    def stop(self) -> None:
        if self._loop.is_closed():
            return
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=10.0)
        if not self._thread.is_alive():
            self._loop.close()


class TemporalSubmitter:
    """Same contract as ``AttemptRunner.submit``; the work runs in Temporal."""

    def __init__(
        self,
        client: WorkflowClient,
        github: ServiceGitHub,
        state: StateStore,
        store: ContentStore,
        *,
        loop: LoopThread,
    ) -> None:
        self._client = client
        self._github = github
        self._state = state
        self._store = store
        self._loop = loop
        self._lock = threading.Lock()

    # ------------------------------------------------------------ submitting

    def submit(self, trigger: Trigger) -> str:
        """Start an attempt, superseding the pull request's in-flight ones; return its run id."""
        if isinstance(trigger, PullRequestLocator):
            # the run id needs the head SHA, and the API's answer wins over the locator's
            pr = self._github.pull_request(trigger)
        else:
            pr = trigger
        with self._lock:
            pr = replace(pr, attempt=self._state.next_attempt(pr.repo, pr.pr_number, pr.head_sha))
            for row in self._state.in_flight(pr.repo, pr.pr_number):
                if self._loop.call(self._client.is_running(row.run_id)):
                    self._loop.call(self._client.cancel(row.run_id))
                else:
                    self._state.end_attempt(row.run_id, AttemptStatus.SUPERSEDED)
            self._state.begin_attempt(
                pr.run_id, pr.repo, pr.pr_number, pr.head_sha, pr.attempt, pr.entry
            )
            try:
                review = ReviewWorkflowInput(
                    run_id=pr.run_id,
                    repo=pr.repo,
                    repo_id=pr.repo_id,
                    pr_number=pr.pr_number,
                    head_sha=pr.head_sha,
                    attempt=pr.attempt,
                    entry=str(pr.entry),
                    trigger_ref=self._store.put("pr", codec.dump("pr", pr)),
                )
                self._loop.call(
                    self._client.start_review(
                        review,
                        task_queue=QUEUE_NAMES["github"],
                        execution_timeout=EXECUTION_TIMEOUT,
                    )
                )
            except Exception as exc:
                _LOG.error("start failed run=%s error=%s", pr.run_id, type(exc).__name__)
                self._state.end_attempt(pr.run_id, AttemptStatus.FAILED)
                raise
        return pr.run_id

    # ------------------------------------------------------------ queries

    def active(self, repo: str, pr_number: int) -> tuple[str, ...]:
        """Run ids of this pull request that are in flight and whose workflow runs."""
        with self._lock:
            return tuple(
                row.run_id
                for row in self._state.in_flight(repo, pr_number)
                if self._loop.call(self._client.is_running(row.run_id))
            )

    def settle_orphans(self, repo: str, pr_number: int) -> int:
        """End in-flight attempts whose workflow does not run as ``failed``; the count."""
        settled = 0
        with self._lock:
            for row in self._state.in_flight(repo, pr_number):
                running = self._loop.call(self._client.is_running(row.run_id))
                if not running and self._state.end_attempt(row.run_id, AttemptStatus.FAILED):
                    settled += 1
        return settled

    def shutdown(self, *, supersede_running: bool) -> None:
        """Stop the loop. Workflows are durable: nothing is cancelled, whatever the flag says."""
        del supersede_running
        self._loop.stop()
