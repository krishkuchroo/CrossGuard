"""``PRReviewWorkflow``: the review as one Temporal workflow whose id is the run id.

NEVER EXECUTED AGAINST A TEMPORAL SERVER. No server binary was available when this was written.
What was checked is limited to this: the module passes the SDK's sandbox preparation, imports
only the modules the AST test allows, and the activities it names exist on the queues it names.
The server-backed tests (``tests/test_worker_integration.py``) were written and not run.

Order (``messages.REVIEW_ORDER``): ``prepare``, ``check_eligibility``, ``scan``,
``manifest_checks``, ``triage``, ``verify``, ``corroborate``, ``request_proof``,
``propose_patch``, ``verify_patch``, ``gate``, ``conclude``; then ``finish``. Activities are
referenced by name, so no pipeline, HTTP or database module enters the workflow sandbox. Each
call is a ``StageCall`` built from ``messages.STAGE_REFS`` and answers a ``StageResult``;
nothing but ids and digests crosses a boundary.

Every exit path closes the attempt: normal completion, the body timer, cancellation (a newer
attempt superseded this one) and any activity failure. Unless the body completed, the workflow
runs ``abort`` (it ends the Check Run) and then ``finish`` (final audit event, ledger chain,
``end_attempt``, trees removed), each inside ``asyncio.shield``. The Python SDK has no
cancellation-proof scope; the workflow task receives a cancellation once, and after catching it
can still schedule activities. A failed ``abort`` does not stop ``finish``.

A pull request that cannot be reviewed. ``prepare`` does not publish that itself: it answers
``REFUSED`` with the digest of the reason, and ``abort`` publishes it. Temporal takes one answer
per activity and drops that of a try past its time limit, so a late try cannot conclude the Check
Run of the one that was accepted.

Stopping. A cancellation request (a newer attempt superseded this one) and the body timer both
ask the running stage activity to cancel. These activities do not heartbeat, so the SDK absorbs
the request and the stage activity completes normally. The body therefore checks, after every
stage activity returns, whether a cancellation was requested (``workflow.cancellation_reason()``)
or the body timer fired, and leaves through the same exit as a failure; no further stage is
scheduled. The timer is the workflow's own ``asyncio.sleep`` task, which sets a flag and cancels
the body, so the deadline is a recorded event and replays the same way. ``abort`` and ``finish``
are awaited through ``asyncio.shield`` in a loop that survives a cancellation arriving while they
run, so the request that stopped the body cannot stop the cleanup.

Cancellation and the activities. Every stage activity runs with
``ActivityCancellationType.WAIT_CANCELLATION_COMPLETED``: cleanup is scheduled only after the
stage that was running has finished, failed or passed its time limit. In the last case its thread
can still run beside ``abort`` and ``finish``; the server drops its answer, and ``finish`` removes
its directory (``activities`` and ``checkouts`` say what such a try may do). The Python SDK
delivers a cancellation to a synchronous activity only through heartbeats, and these activities do
not heartbeat, so a cancelled workflow waits for the running stage to end before cleanup starts.

Time limits. All tries of a stage together end at most ``STOP_GRACE`` after the body timer
(``schedule_to_close``). Without that a stage that never ends would hold the workflow until the
server ends it at ``EXECUTION_TIMEOUT``, ``abort`` would not run, and the head would be started
again without end. Nothing is lost: a result that comes after the body timer is not used.
``conclude`` has no such limit, because its result is. Time past ``EXECUTION_TIMEOUT`` is left to
the API's reconciler, which aborts the Check Run left open, also on a head that was replaced
since, and starts a fresh attempt only for the current head of an open pull request.

Faults that may pass. Storage, the network or GitHub can fail for reasons that say nothing about
the commit, so the stage that failed is tried again (``STAGE_TRIES``) and nothing else is: the refs
of the stages before it are kept here, and no stage whose answer arrived runs a second time. A
stage that calls a model has two tries at most, because each can cost a model call; what is tried
again inside a model call is the pipeline's decision. After the last try the review ends through
``abort`` as one failed check; when ``prepare`` is what failed, it ends as cancelled and the head
is started again, up to ``activities.MAX_ATTEMPTS``.

Order under load. A queue is not first come, first served: the step that is nearer to the end of a
review goes first (``PRIORITIES``), so that a review that has begun ends before the next one is
scanned. Without that, all scans of a burst ran before any of the short steps after them, and with
200 pull requests at once nearly every review passed its time limit with only its scan done. The
server decides the order; one that does not know priorities takes the tasks as they come.

The time limits above win. Once the body timer has fired the attempt ends as timed out. A stage
that fails so late that the wait before its next try would pass ``schedule_to_close`` has no
further try either, and the attempt ends as failed. A worker that is killed is noticed only at
``start_to_close``, because nothing heartbeats: on the llm queue that is the body timer itself, so
a model stage then has no second try.

Determinism: no randomness, I/O or threads here, and no clock but ``workflow.now()``, which is
the time recorded in the history and replays the same way. The only timer is the
``asyncio.sleep`` in ``_expire``, which the SDK's loop provides.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta

from temporalio import workflow
from temporalio.common import Priority, RetryPolicy
from temporalio.exceptions import is_cancelled_exception

with workflow.unsafe.imports_passed_through():
    from crossguard_worker.messages import (
        ACTIVITY_QUEUES,
        DIGEST_RE,
        NON_RETRYABLE_TYPES,
        QUEUE_NAMES,
        REFUSED,
        REVIEW_ORDER,
        STAGE_OUTPUT,
        STAGE_REFS,
        WORKFLOW_NAME,
        ReviewWorkflowInput,
        StageCall,
        StageResult,
    )

BODY_TIMEOUT = timedelta(seconds=900)
"""The whole body (``prepare`` through ``conclude``) runs under this timer."""

EXECUTION_TIMEOUT = timedelta(seconds=1020)
"""The backstop the submitter sets on the workflow execution."""

STOP_GRACE = timedelta(seconds=10)
"""How long after the body timer the running stage may still end by itself."""

START_TO_CLOSE: dict[str, timedelta] = {
    "github": timedelta(seconds=120),
    "scan": timedelta(seconds=600),
    "llm": timedelta(seconds=900),
    "sandbox": timedelta(seconds=780),
}
"""Queue key to an activity's ``start_to_close`` timeout."""

STAGE_TRIES: dict[str, int] = {
    name: 2 if ACTIVITY_QUEUES[name] == "llm" else 5 for name in REVIEW_ORDER
} | {"prepare": 3}
"""How often a stage runs at most. Every stage on the ``llm`` queue counts as one that calls a
model. ``prepare`` has fewer tries because one can cost hundreds of GitHub requests, and because a
review that ends in it is started again anyway (``activities.MAX_ATTEMPTS``)."""

FIRST_WAIT = timedelta(seconds=5)
"""The wait before a stage's second try. It doubles each time: 75 s in all for five tries, which
a restart of GitHub or of the database can fit in."""

STAGE_RETRIES: dict[str, RetryPolicy] = {
    name: RetryPolicy(
        initial_interval=FIRST_WAIT,
        backoff_coefficient=2.0,
        maximum_attempts=tries,
        non_retryable_error_types=list(NON_RETRYABLE_TYPES),
    )
    for name, tries in STAGE_TRIES.items()
}

PRIORITIES: dict[str, Priority] = {
    name: Priority(priority_key=key)
    for name, key in {
        # github; the first two are equal, because ``prepare`` makes the Check Run people wait for
        "prepare": 3,
        "check_eligibility": 3,
        "conclude": 1,
        "abort": 1,
        "finish": 1,
        # scan
        "scan": 4,
        "manifest_checks": 3,
        "triage": 2,
        "gate": 1,
        # llm
        "verify": 4,
        "corroborate": 3,
        "request_proof": 2,
        "propose_patch": 1,
        # sandbox
        "verify_patch": 1,
    }.items()
}
"""Activity name to its place in its queue: the lowest number runs first. A server takes 1 to 5."""

CLEANUP_RETRIES = RetryPolicy(
    maximum_attempts=3, non_retryable_error_types=list(NON_RETRYABLE_TYPES)
)
"""For ``abort`` and ``finish``. The waits are short: about 110 s are left for both."""

STAGE_CANCELLATION = workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED
"""How every stage activity treats a cancellation of the workflow (amendments 1 and 2)."""

_COMPLETED = "completed"
_SUPERSEDED = "superseded"


class UnexpectedResult(Exception):
    """An activity answered something the workflow did not ask for."""


class _Superseded(Exception):
    """A stage reported that its attempt is no longer in flight, or a cancel was requested."""


class _TimedOut(Exception):
    """The body timer fired."""


class _Refused(Exception):
    """``prepare`` answered that the pull request cannot be reviewed."""


@workflow.defn(name=WORKFLOW_NAME)
class PRReviewWorkflow:
    def __init__(self) -> None:
        self._stage = "prepare"
        self._context: str | None = None
        self._record: str | None = None
        self._refusal: str | None = None
        self._expired = False

    @workflow.run
    async def run(self, review: ReviewWorkflowInput) -> StageResult:
        status = "failed"
        body = asyncio.ensure_future(self._body(review))
        timer = asyncio.ensure_future(self._expire(body))
        try:
            await body
            status = _COMPLETED
        except _TimedOut:
            status = "timed_out"
        except _Superseded:
            status = _SUPERSEDED
        except _Refused:
            # a newer attempt that asked this one to stop comes first, as after any other stage
            status = _SUPERSEDED if workflow.cancellation_reason() is not None else REFUSED
        except (Exception, asyncio.CancelledError) as exc:
            status = self._classify(exc)
        finally:
            timer.cancel()
        if status != _COMPLETED:
            ref = self._refusal if status == REFUSED else self._context
            try:
                await self._uninterruptible(
                    "abort", StageResult(review.run_id, self._stage, ref, status)
                )
            except Exception:
                # a failed abort must not stop finish; the reconciler settles what is left
                workflow.logger.warning("abort did not complete; the reconciler settles it")
        if status == REFUSED:
            status = "failed"  # how the attempt ends
        closing = StageResult(review.run_id, self._stage, self._context, status)
        await self._uninterruptible("finish", closing)
        return StageResult(review.run_id, "finish", self._record, status)

    async def _expire(self, body: asyncio.Future[None]) -> None:
        """The body timer: sets the flag the body checks, and asks the running stage to stop."""
        await asyncio.sleep(BODY_TIMEOUT.total_seconds())
        self._expired = True
        body.cancel()

    def _classify(self, exc: BaseException) -> str:
        if workflow.cancellation_reason() is not None:
            return _SUPERSEDED
        if self._expired:
            return "timed_out"
        return _SUPERSEDED if is_cancelled_exception(exc) else "failed"

    def _halt_if_requested(self) -> None:
        """Leave the body once a cancellation was requested or the timer fired."""
        if workflow.cancellation_reason() is not None:
            raise _Superseded
        if self._expired:
            raise _TimedOut

    async def _uninterruptible(self, name: str, closing: StageResult) -> StageResult:
        """Run a cleanup activity; a cancellation arriving meanwhile never cancels it."""
        task = asyncio.ensure_future(self._github(name, closing))
        while True:
            try:
                return await asyncio.shield(task)
            except asyncio.CancelledError:
                if task.done():
                    return task.result()

    async def _body(self, review: ReviewWorkflowInput) -> None:
        refs: dict[str, str] = {"trigger": review.trigger_ref}
        latest = workflow.now() + BODY_TIMEOUT + STOP_GRACE
        for name in REVIEW_ORDER:
            self._stage = name
            call = StageCall(review.run_id, name, {key: refs[key] for key in STAGE_REFS[name]})
            queue = ACTIVITY_QUEUES[name]
            result = await workflow.execute_activity(
                name,
                call,
                task_queue=QUEUE_NAMES[queue],
                start_to_close_timeout=START_TO_CLOSE[queue],
                schedule_to_close_timeout=(
                    latest - workflow.now() if name != REVIEW_ORDER[-1] else None
                ),
                retry_policy=STAGE_RETRIES[name],
                priority=PRIORITIES[name],
                cancellation_type=STAGE_CANCELLATION,
                result_type=StageResult,
            )
            ref = self._checked(review, name, result)
            refs[STAGE_OUTPUT[name]] = ref
            if name == "prepare":
                self._context = ref
            elif name == "conclude":
                self._record = ref
            if name != REVIEW_ORDER[-1]:
                self._halt_if_requested()

    def _checked(self, review: ReviewWorkflowInput, name: str, result: StageResult) -> str:
        if result.run_id != review.run_id or result.stage != name:
            raise UnexpectedResult
        if result.status == _SUPERSEDED:
            raise _Superseded
        refused = result.status == REFUSED and name == REVIEW_ORDER[0]
        if result.status != _COMPLETED and not refused:
            raise UnexpectedResult
        if result.ref is None or DIGEST_RE.fullmatch(result.ref) is None:
            raise UnexpectedResult
        if refused:
            self._refusal = result.ref
            raise _Refused
        return result.ref

    async def _github(self, name: str, closing: StageResult) -> StageResult:
        return await workflow.execute_activity(
            name,
            closing,
            task_queue=QUEUE_NAMES["github"],
            start_to_close_timeout=START_TO_CLOSE["github"],
            retry_policy=CLEANUP_RETRIES,
            priority=PRIORITIES[name],
            result_type=StageResult,
        )
