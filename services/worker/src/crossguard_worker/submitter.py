"""The Temporal-backed submitter: the ``AttemptRunner.submit`` contract over ``PRReviewWorkflow``.

NEVER EXECUTED AGAINST A TEMPORAL SERVER. It is tested against a fake client only
(``testing.FakeWorkflowClient``) and against a recording stub of the SDK client.

``submit(trigger)`` resolves a locator through the GitHub client, allocates the attempt number
from the state store, asks every in-flight workflow of the same pull request to cancel and ends
each of those attempts ``superseded`` at once, records the new attempt,
stores the trigger as a content blob and starts the workflow with id = run id. The workflow input
holds ids and digests only; the id is rejected when it was ever used (the reuse policy rejects
duplicates and the conflict policy fails), so a repeated submit of one attempt cannot start a
second run.

``submit``, ``active`` and ``settle_orphans`` take one lock, so the reconciler cannot see an
attempt that ``submit`` has begun but whose workflow is not started yet.

The SDK client is asynchronous and the API is not: a ``LoopThread`` runs the client's coroutines
on a private event loop.

``build_temporal_submitter`` is what ``crossguard serve`` uses when ``driver = "temporal"``: it
connects to the server, runs the workflow tasks and the github queue's activities on its loop
(the App key stays in that process) and returns the submitter. Given a ``client`` it starts no
worker, which is how the API's tests use it.

Stated residual: a cancelled attempt's activities may still write one last Check Run update
(``abort`` and ``conclude`` are idempotent but a straggler can conclude its own old Check Run).
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import logging
import threading
from collections.abc import Callable, Coroutine, Sequence
from dataclasses import replace
from datetime import timedelta
from typing import TYPE_CHECKING, Any, Protocol, TypeVar

from temporalio.client import WorkflowExecutionStatus
from temporalio.common import WorkflowIDConflictPolicy, WorkflowIDReusePolicy
from temporalio.exceptions import WorkflowAlreadyStartedError
from temporalio.service import RPCError, RPCStatusCode
from temporalio.worker import Worker

from crossguard_api.config import ConfigError
from crossguard_api.events import Trigger
from crossguard_api.github_port import ServiceGitHub
from crossguard_api.state import AttemptStatus, StateStore
from crossguard_ops.review import review_ended
from crossguard_ops.telemetry import Telemetry, build_telemetry
from crossguard_pipeline import PullRequestLocator

from . import codec
from .activities import ReviewActivities, StageLedger, deps_for_queue
from .messages import QUEUE_NAMES, WORKFLOW_NAME, ReviewWorkflowInput
from .refs import ContentStore, SqlContentStore
from .serving import connect_client, worker_options
from .workflow import EXECUTION_TIMEOUT, PRReviewWorkflow

if TYPE_CHECKING:
    from temporalio.client import Client

    from crossguard_api.config import ServiceConfig
    from crossguard_api.db import Database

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

    def start(self, coro: Coroutine[Any, Any, _T]) -> concurrent.futures.Future[_T]:
        """Run a long-lived coroutine (a worker) on the loop without waiting for it."""
        return asyncio.run_coroutine_threadsafe(coro, self._loop)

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
        closers: Sequence[Callable[[], None]] = (),
        telemetry: Telemetry | None = None,
    ) -> None:
        self._telemetry = (
            build_telemetry("crossguard-api", None) if telemetry is None else telemetry
        )
        self._closers = tuple(closers)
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
                # ended at once, so a stage of the old attempt that starts later finds it no
                # longer in flight and touches nothing; its ``finish`` is idempotent
                self._end(row.run_id, AttemptStatus.SUPERSEDED)
            self._state.begin_attempt(
                pr.run_id, pr.repo, pr.pr_number, pr.head_sha, pr.attempt, pr.entry
            )
            self._telemetry.review_begun(pr.run_id)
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
                self._end(pr.run_id, AttemptStatus.FAILED)
                raise
        return pr.run_id

    def _end(self, run_id: str, status: AttemptStatus) -> bool:
        """End an attempt here, where no ``finish`` will write its root span.

        Its workflow may still send requests to GitHub, so their count is not final.
        """
        ended = self._state.end_attempt(run_id, status)
        if ended:
            review_ended(self._telemetry, self._state, run_id, status.value, requests_final=False)
        return ended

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
                if not running and self._end(row.run_id, AttemptStatus.FAILED):
                    settled += 1
        return settled

    def shutdown(self, *, supersede_running: bool) -> None:
        """Stop the worker and the loop. Workflows are durable: nothing is cancelled."""
        del supersede_running
        for close in self._closers:
            try:
                close()
            except Exception as exc:
                _LOG.error("worker not stopped error=%s", type(exc).__name__)
        self._loop.stop()


def _log_worker_end(done: concurrent.futures.Future[None]) -> None:
    if done.cancelled():
        return
    error = done.exception()
    if error is not None:
        _LOG.error("the github queue worker stopped error=%s", type(error).__name__)


def build_temporal_submitter(
    config: ServiceConfig,
    github: ServiceGitHub,
    state: StateStore,
    sink: StageLedger,
    db: Database,
    *,
    client: WorkflowClient | None = None,
    telemetry: Telemetry | None = None,
) -> TemporalSubmitter:
    """The submitter ``crossguard serve`` uses for ``driver = "temporal"``.

    ``db`` is the state database; the content store lives in it. With ``client`` given nothing
    is connected and no worker is started. Otherwise this connects to ``config.temporal_address``
    (failure: ``ConfigError`` naming the address) and runs, on a private loop, a worker for the
    workflow and for the github queue's activities: the only worker that holds the App key.
    """
    store = SqlContentStore(db)
    store.ensure_schema()
    if telemetry is None:
        telemetry = build_telemetry("crossguard-api", None)
    loop = LoopThread()
    if client is not None:
        return TemporalSubmitter(client, github, state, store, loop=loop, telemetry=telemetry)
    try:
        started = loop.call(
            _start_worker(config, github, state, sink, store, telemetry), timeout=60.0
        )
    except Exception:
        loop.stop()
        raise ConfigError(
            f"cannot reach Temporal at {config.temporal_address}: check temporal_address "
            "and that the server is running"
        ) from None
    worker, sdk_client = started
    run = loop.start(worker.run())
    run.add_done_callback(_log_worker_end)

    def stop_worker() -> None:
        loop.call(worker.shutdown(), timeout=60.0)

    return TemporalSubmitter(
        TemporalWorkflowClient(sdk_client),
        github,
        state,
        store,
        loop=loop,
        closers=(stop_worker,),
        telemetry=telemetry,
    )


async def _start_worker(
    config: ServiceConfig,
    github: ServiceGitHub,
    state: StateStore,
    sink: StageLedger,
    store: ContentStore,
    telemetry: Telemetry,
) -> tuple[Worker, Client]:
    client = await connect_client(
        config.temporal_address,
        config.temporal_namespace,
        config.otlp_endpoint,
        telemetry.instance_id,
    )
    deps = deps_for_queue(
        "github",
        store=store,
        audit=sink,
        checkouts_root=config.workdir,
        github=github,
        state=state,
        service=config,
        attempts=state,
        telemetry=telemetry,
    )
    options = worker_options(
        ReviewActivities(deps).for_queue("github"), config.max_concurrent_runs + 2
    )
    worker = Worker(
        client,
        task_queue=QUEUE_NAMES["github"],
        workflows=[PRReviewWorkflow],
        **options,
    )
    return worker, client
