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

Cancellation and the activities. Every stage activity runs with
``ActivityCancellationType.WAIT_CANCELLATION_COMPLETED``: cleanup is scheduled only after the
stage that was running has finished or failed, so ``abort`` never races a stage that still writes
under the attempt directory or has just created a Check Run. Residual: the Python SDK delivers a
cancellation to a synchronous activity only through heartbeats, and these activities do not
heartbeat, so a cancelled workflow waits for the running stage to end (at most its
``start_to_close`` timeout) before cleanup starts. Time past ``EXECUTION_TIMEOUT`` is left to
the API's reconciler, which aborts the stale Check Run and starts a fresh attempt.

Determinism: no clock, randomness, I/O or threads here. The only timer is
``asyncio.wait_for``'s, which the SDK's loop provides.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import is_cancelled_exception

with workflow.unsafe.imports_passed_through():
    from crossguard_worker.messages import (
        ACTIVITY_QUEUES,
        DIGEST_RE,
        NON_RETRYABLE_TYPES,
        QUEUE_NAMES,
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

START_TO_CLOSE: dict[str, timedelta] = {
    "github": timedelta(seconds=120),
    "scan": timedelta(seconds=600),
    "llm": timedelta(seconds=900),
    "sandbox": timedelta(seconds=780),
}
"""Queue key to an activity's ``start_to_close`` timeout."""

RETRY_POLICIES: dict[str, RetryPolicy] = {
    "github": RetryPolicy(maximum_attempts=3, non_retryable_error_types=list(NON_RETRYABLE_TYPES)),
    "scan": RetryPolicy(maximum_attempts=3, non_retryable_error_types=list(NON_RETRYABLE_TYPES)),
    "llm": RetryPolicy(maximum_attempts=1),
    "sandbox": RetryPolicy(maximum_attempts=1),
}
"""Queue key to a retry policy. The pipeline does its own typed retries for model and sandbox."""

STAGE_CANCELLATION = workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED
"""How every stage activity treats a cancellation of the workflow (amendments 1 and 2)."""

_COMPLETED = "completed"
_SUPERSEDED = "superseded"


class UnexpectedResult(Exception):
    """An activity answered something the workflow did not ask for."""


class _Superseded(Exception):
    """A stage reported that its attempt is no longer in flight."""


@workflow.defn(name=WORKFLOW_NAME)
class PRReviewWorkflow:
    def __init__(self) -> None:
        self._stage = "prepare"
        self._context: str | None = None
        self._record: str | None = None
        self._abort_failed = False

    @workflow.run
    async def run(self, review: ReviewWorkflowInput) -> StageResult:
        status = "failed"
        try:
            await asyncio.wait_for(self._body(review), BODY_TIMEOUT.total_seconds())
            status = _COMPLETED
        except TimeoutError:
            status = "timed_out"
        except (asyncio.CancelledError, _Superseded):
            status = _SUPERSEDED
        except Exception as exc:
            status = _SUPERSEDED if is_cancelled_exception(exc) else "failed"
        closing = StageResult(review.run_id, self._stage, self._context, status)
        if status != _COMPLETED:
            try:
                await asyncio.shield(self._github("abort", closing))
            except (Exception, asyncio.CancelledError):
                # a failed abort must not stop finish; the reconciler settles what is left
                self._abort_failed = True
        await asyncio.shield(self._github("finish", closing))
        return StageResult(review.run_id, "finish", self._record, status)

    async def _body(self, review: ReviewWorkflowInput) -> None:
        refs: dict[str, str] = {"trigger": review.trigger_ref}
        for name in REVIEW_ORDER:
            self._stage = name
            call = StageCall(review.run_id, name, {key: refs[key] for key in STAGE_REFS[name]})
            queue = ACTIVITY_QUEUES[name]
            result = await workflow.execute_activity(
                name,
                call,
                task_queue=QUEUE_NAMES[queue],
                start_to_close_timeout=START_TO_CLOSE[queue],
                retry_policy=RETRY_POLICIES[queue],
                cancellation_type=STAGE_CANCELLATION,
                result_type=StageResult,
            )
            ref = self._checked(review, name, result)
            refs[STAGE_OUTPUT[name]] = ref
            if name == "prepare":
                self._context = ref
            elif name == "conclude":
                self._record = ref

    @staticmethod
    def _checked(review: ReviewWorkflowInput, name: str, result: StageResult) -> str:
        if result.run_id != review.run_id or result.stage != name:
            raise UnexpectedResult
        if result.status == _SUPERSEDED:
            raise _Superseded
        if result.status != _COMPLETED:
            raise UnexpectedResult
        if result.ref is None or DIGEST_RE.fullmatch(result.ref) is None:
            raise UnexpectedResult
        return result.ref

    async def _github(self, name: str, closing: StageResult) -> StageResult:
        return await workflow.execute_activity(
            name,
            closing,
            task_queue=QUEUE_NAMES["github"],
            start_to_close_timeout=START_TO_CLOSE["github"],
            retry_policy=RETRY_POLICIES["github"],
            result_type=StageResult,
        )
