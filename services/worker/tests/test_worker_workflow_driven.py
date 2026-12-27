"""``PRReviewWorkflow`` driven through the SDK's real workflow instance by hand-built activations.

No Temporal server, no core worker, no network: the test builds the SDK's workflow instance
(``UnsandboxedWorkflowRunner``, so the SDK's own event loop, timers, activity handles and
cancellation handling run) and feeds it the activations a server would send: initialise, resolve
an activity, fire a timer, request cancellation. It then reads the commands the instance emits.
That shows what the workflow schedules in each situation. It does not show that a server or a
worker delivers those activations the way these tests assume.

The SDK pieces used here are private (``temporalio.worker._workflow_instance`` and
``temporalio.workflow._Definition``); they are reached through ``Any`` so the module has no
type-ignore comments, and a failure to build the instance after an SDK upgrade is a test error,
not a silent pass.
"""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import importlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, cast

import temporalio.bridge.proto.activity_result as activity_result
import temporalio.bridge.proto.workflow_activation as activation
import temporalio.common as temporal_common
import temporalio.converter as converter
import temporalio.workflow as temporal_workflow
from google.protobuf.timestamp_pb2 import Timestamp
from temporalio.api.common.v1 import Payloads
from temporalio.api.enums.v1 import RetryState, TimeoutType

from crossguard_worker.messages import (
    ACTIVITY_QUEUES,
    QUEUE_NAMES,
    REFUSED,
    REVIEW_ORDER,
    ReviewWorkflowInput,
    StageCall,
    StageResult,
)
from crossguard_worker.workflow import (
    BODY_TIMEOUT,
    EXECUTION_TIMEOUT,
    PRIORITIES,
    START_TO_CLOSE,
    PRReviewWorkflow,
)

RUN_ID = "pr:example-org/acme-ledger:12:" + "a" * 40 + ":1"
REVIEW = ReviewWorkflowInput(
    RUN_ID, "example-org/acme-ledger", 5001, 12, "a" * 40, 1, "webhook", "b" * 64
)
WAIT_CANCELLATION_COMPLETED = 1  # the protocol's ActivityCancellationType value
TRY_CANCEL = 0


def digest(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()


@dataclass(frozen=True)
class Scheduled:
    name: str
    seq: int
    queue: str
    timeout: datetime.timedelta
    whole: datetime.timedelta | None
    """The limit for all tries together, if there is one."""
    cancellation_type: int
    argument: Any
    tries: int
    """How often the server may run it."""
    waits: tuple[float, ...]
    """The seconds the server waits between those tries."""
    final_errors: tuple[str, ...]
    """The error types after which the server does not try again."""
    priority: int
    """Its place in its queue; 0 if the workflow named none."""


@dataclass(frozen=True)
class Commands:
    scheduled: tuple[Scheduled, ...]
    cancelled: tuple[int, ...]
    """Sequence numbers of ``request_cancel_activity`` commands."""
    timers: tuple[int, ...]
    other: tuple[str, ...]
    completed: StageResult | None

    @property
    def names(self) -> list[str]:
        return [item.name for item in self.scheduled]


def waits_of(policy: Any) -> tuple[float, ...]:
    """What the server's documentation says about ``policy``: each wait is the last one times the
    coefficient, a second at first when none is set."""
    first = policy.initial_interval.ToTimedelta().total_seconds() or 1.0
    factor = policy.backoff_coefficient or 2.0
    return tuple(first * factor**number for number in range(policy.maximum_attempts - 1))


class Driver:
    """One workflow instance and the activations fed to it."""

    def __init__(self) -> None:
        self._payloads = converter.DefaultPayloadConverter()
        self.elapsed = datetime.timedelta()
        """How far the activations' clock is ahead of the real one."""
        private_instance = cast(
            "Any", importlib.import_module("temporalio.worker._workflow_instance")
        )
        definition = cast("Any", temporal_workflow)._Definition.must_from_class(PRReviewWorkflow)
        now = datetime.datetime.now(datetime.UTC)
        info = temporal_workflow.Info(
            attempt=1,
            continued_run_id=None,
            cron_schedule=None,
            execution_timeout=None,
            first_execution_run_id="r",
            headers={},
            namespace="default",
            original_execution_run_id="r",
            parent=None,
            root=None,
            priority=temporal_common.Priority.default,
            raw_memo={},
            retry_policy=None,
            run_id="r",
            run_timeout=None,
            search_attributes={},
            start_time=now,
            task_queue=QUEUE_NAMES["github"],
            task_timeout=datetime.timedelta(seconds=10),
            typed_search_attributes=temporal_common.TypedSearchAttributes.empty,
            workflow_id=RUN_ID,
            workflow_start_time=now,
            workflow_type="PRReviewWorkflow",
        )
        details = private_instance.WorkflowInstanceDetails(
            payload_converter_factory=lambda: converter.DefaultPayloadConverter(),
            failure_converter_class=converter.DefaultFailureConverter,
            interceptor_classes=[],
            defn=definition,
            info=info,
            randomness_seed=1,
            extern_functions={},
            disable_eager_activity_execution=False,
            worker_level_failure_exception_types=[],
            patch_activation_callback=None,
            last_completion_result=Payloads(),
            last_failure=None,
        )
        self._instance = private_instance.UnsandboxedWorkflowRunner().create_instance(details)

    # ------------------------------------------------------------ activations

    def _stamp(self) -> Timestamp:
        stamp = Timestamp()
        stamp.FromDatetime(datetime.datetime.now(datetime.UTC) + self.elapsed)
        return stamp

    def _activate(self, *jobs: Any) -> Commands:
        message = activation.WorkflowActivation(
            run_id="r", timestamp=self._stamp(), is_replaying=False
        )
        message.jobs.extend(jobs)
        completion = self._instance.activate(message)
        assert completion.HasField("successful"), "the activation failed"
        return self._read(completion.successful.commands)

    def _read(self, commands: Any) -> Commands:
        scheduled: list[Scheduled] = []
        cancelled: list[int] = []
        timers: list[int] = []
        other: list[str] = []
        completed: StageResult | None = None
        for command in commands:
            kind = command.WhichOneof("variant")
            if kind == "schedule_activity":
                body = command.schedule_activity
                (argument,) = self._payloads.from_payloads(
                    list(body.arguments),
                    [StageCall if body.activity_type in REVIEW_ORDER else StageResult],
                )
                scheduled.append(
                    Scheduled(
                        body.activity_type,
                        body.seq,
                        body.task_queue,
                        body.start_to_close_timeout.ToTimedelta(),
                        body.schedule_to_close_timeout.ToTimedelta()
                        if body.HasField("schedule_to_close_timeout")
                        else None,
                        int(body.cancellation_type),
                        argument,
                        body.retry_policy.maximum_attempts,
                        waits_of(body.retry_policy),
                        tuple(body.retry_policy.non_retryable_error_types),
                        body.priority.priority_key,
                    )
                )
            elif kind == "request_cancel_activity":
                cancelled.append(command.request_cancel_activity.seq)
            elif kind == "start_timer":
                timers.append(command.start_timer.seq)
            elif kind == "complete_workflow_execution":
                (completed,) = self._payloads.from_payloads(
                    [command.complete_workflow_execution.result], [StageResult]
                )
            else:
                other.append(str(kind))
        return Commands(tuple(scheduled), tuple(cancelled), tuple(timers), tuple(other), completed)

    def start(self, review: ReviewWorkflowInput = REVIEW) -> Commands:
        job = activation.InitializeWorkflow(
            workflow_type="PRReviewWorkflow", workflow_id=RUN_ID, randomness_seed=1
        )
        job.arguments.extend(self._payloads.to_payloads([review]))
        job.start_time.CopyFrom(self._stamp())
        return self._activate(activation.WorkflowActivationJob(initialize_workflow=job))

    def complete(self, item: Scheduled, *, status: str = "completed") -> Commands:
        """Resolve ``item`` as completed with a ``StageResult`` of the right shape."""
        if item.name in ("abort", "finish"):
            return self.answer(item, StageResult(RUN_ID, item.name, None, item.argument.status))
        return self.answer(item, StageResult(RUN_ID, item.name, digest(item.name), status))

    def answer(self, item: Scheduled, answer: StageResult) -> Commands:
        resolution = activity_result.ActivityResolution()
        resolution.completed.result.CopyFrom(self._payloads.to_payloads([answer])[0])
        return self._resolve(item, resolution)

    def fail(self, item: Scheduled) -> Commands:
        resolution = activity_result.ActivityResolution()
        resolution.failed.failure.message = "failed"
        resolution.failed.failure.application_failure_info.type = "Injected"
        return self._resolve(item, resolution)

    def time_out(self, item: Scheduled) -> Commands:
        """What the server answers once the limit for all tries together has passed."""
        resolution = activity_result.ActivityResolution()
        failure = resolution.failed.failure
        failure.activity_failure_info.retry_state = RetryState.RETRY_STATE_TIMEOUT
        failure.cause.timeout_failure_info.timeout_type = TimeoutType.TIMEOUT_TYPE_SCHEDULE_TO_CLOSE
        return self._resolve(item, resolution)

    def cancelled(self, item: Scheduled) -> Commands:
        resolution = activity_result.ActivityResolution()
        resolution.cancelled.failure.message = "cancelled"
        resolution.cancelled.failure.canceled_failure_info.SetInParent()
        return self._resolve(item, resolution)

    def _resolve(self, item: Scheduled, resolution: Any) -> Commands:
        job = activation.ResolveActivity(seq=item.seq, result=resolution)
        return self._activate(activation.WorkflowActivationJob(resolve_activity=job))

    def request_cancel(self) -> Commands:
        job = activation.CancelWorkflow(reason="a newer attempt replaced this one")
        return self._activate(activation.WorkflowActivationJob(cancel_workflow=job))

    def fire(self, seq: int) -> Commands:
        return self._activate(
            activation.WorkflowActivationJob(fire_timer=activation.FireTimer(seq=seq))
        )


def scenario(body: Callable[[Driver], None]) -> None:
    """Run ``body`` inside an event loop (the SDK builds its instance on a running loop)."""

    async def run() -> None:
        body(Driver())

    asyncio.run(run())


def advance_to(driver: Driver, stage: str) -> tuple[Scheduled, list[str]]:
    """Complete stages until ``stage`` is scheduled; return it and the names completed so far."""
    commands = driver.start()
    done: list[str] = []
    while True:
        (item,) = commands.scheduled
        if item.name == stage:
            return item, done
        done.append(item.name)
        commands = driver.complete(item)


def only(commands: Commands) -> Scheduled:
    (item,) = commands.scheduled
    return item


# ---------------------------------------------------------------- the happy path (positive control)


def test_a_healthy_run_schedules_every_stage_in_order_on_its_queue_then_finish() -> None:
    def body(driver: Driver) -> None:
        commands = driver.start()
        assert len(commands.timers) == 1  # the body timer
        seen: list[Scheduled] = []
        while commands.completed is None:
            item = only(commands)
            seen.append(item)
            commands = driver.complete(item)
        assert [item.name for item in seen] == [*REVIEW_ORDER, "finish"]
        assert all(item.priority == PRIORITIES[item.name].priority_key for item in seen)
        for item in seen[:-1]:
            queue = ACTIVITY_QUEUES[item.name]
            assert item.queue == QUEUE_NAMES[queue]
            assert item.timeout == START_TO_CLOSE[queue]
            assert item.cancellation_type == WAIT_CANCELLATION_COMPLETED
        assert seen[-1].argument.status == "completed"
        assert commands.completed == StageResult(RUN_ID, "finish", digest("conclude"), "completed")

    scenario(body)


# ---------------------------------------------------------------- the time limit


def test_no_stage_can_keep_the_review_from_ending_itself() -> None:
    def body(driver: Driver) -> None:
        tolerance = datetime.timedelta(seconds=5)  # this test's own running time
        commands = driver.start()
        for _ in REVIEW_ORDER[:-1]:
            item = only(commands)
            assert item.whole is not None, item.name
            ends = driver.elapsed + item.whole
            # after the body timer, so that this counts as running out of time ...
            assert ends > BODY_TIMEOUT + tolerance, item.name
            # ... and with time left for abort and finish before the server ends the workflow
            assert ends < EXECUTION_TIMEOUT - datetime.timedelta(seconds=100), item.name
            driver.elapsed += datetime.timedelta(seconds=60)
            commands = driver.complete(item)
        # its result is used even when it comes after the body timer
        assert (only(commands).name, only(commands).whole) == ("conclude", None)

    scenario(body)


def test_a_stage_that_never_ends_times_out_and_the_review_is_ended_by_abort() -> None:
    def body(driver: Driver) -> None:
        (timer,) = (commands := driver.start()).timers
        while (scan := only(commands)).name != "scan":
            commands = driver.complete(scan)
        driver.elapsed = BODY_TIMEOUT
        assert driver.fire(timer).names == []
        assert scan.whole is not None
        driver.elapsed = scan.whole
        after = driver.time_out(scan)
        assert after.names == ["abort"]
        abort = only(after)
        assert (abort.argument.stage, abort.argument.status) == ("scan", "timed_out")
        assert abort.argument.ref == digest("prepare")
        assert driver.complete(abort).names == ["finish"]

    scenario(body)


# ---------------------------------------------------------------- cancellation


def test_a_cancel_during_scan_lets_scan_finish_then_aborts_and_finishes_without_another_stage() -> (
    None
):
    def body(driver: Driver) -> None:
        scan, _ = advance_to(driver, "scan")
        asked = driver.request_cancel()
        assert asked.cancelled == (scan.seq,)  # the running stage is asked to stop
        # the activity does not heartbeat, so it completes normally and the SDK absorbs the request
        after = driver.complete(scan)
        assert after.names == ["abort"]
        abort = only(after)
        assert (abort.argument.stage, abort.argument.status) == ("scan", "superseded")
        assert abort.argument.ref == digest("prepare")
        assert abort.cancellation_type == TRY_CANCEL
        after = driver.complete(abort)
        assert after.names == ["finish"]
        finish = only(after)
        assert (finish.argument.stage, finish.argument.status) == ("scan", "superseded")
        done = driver.complete(finish)
        assert done.completed == StageResult(RUN_ID, "finish", None, "superseded")

    scenario(body)


def test_a_cancel_that_ends_the_running_stage_as_cancelled_also_aborts_then_finishes() -> None:
    def body(driver: Driver) -> None:
        scan, _ = advance_to(driver, "scan")
        driver.request_cancel()
        after = driver.cancelled(scan)  # a heartbeating activity would end like this
        assert after.names == ["abort"]
        abort = only(after)
        assert abort.argument.status == "superseded"
        assert driver.complete(abort).names == ["finish"]

    scenario(body)


def test_a_cancel_during_prepare_schedules_cleanup_after_prepare_returns() -> None:
    def body(driver: Driver) -> None:
        prepare, _ = advance_to(driver, "prepare")
        assert prepare.cancellation_type == WAIT_CANCELLATION_COMPLETED
        driver.request_cancel()
        after = driver.complete(prepare)
        assert after.names == ["abort"]
        abort = only(after)
        assert (abort.argument.stage, abort.argument.status) == ("prepare", "superseded")
        assert abort.argument.ref == digest("prepare")  # the descriptor prepare stored

    scenario(body)


def test_a_cancel_arriving_during_the_cleanup_does_not_cancel_the_cleanup() -> None:
    def body(driver: Driver) -> None:
        scan, _ = advance_to(driver, "scan")
        driver.request_cancel()
        abort = only(driver.complete(scan))
        # a second cancellation request while abort runs: abort is not asked to stop
        again = driver.request_cancel()
        assert again.cancelled == ()
        after = driver.complete(abort)
        assert after.names == ["finish"]
        finish = only(after)
        again = driver.request_cancel()
        assert again.cancelled == ()
        assert driver.complete(finish).completed is not None

    scenario(body)


def test_a_stage_that_reports_a_newer_attempt_ends_the_run_superseded() -> None:
    def body(driver: Driver) -> None:
        triage, _ = advance_to(driver, "triage")
        after = driver.complete(triage, status="superseded")
        abort = only(after)
        assert abort.name == "abort"
        assert abort.argument.status == "superseded"

    scenario(body)


# ---------------------------------------------------------------- the body timer


def test_the_timer_firing_during_scan_lets_scan_finish_then_aborts_timed_out_and_finishes() -> None:
    def body(driver: Driver) -> None:
        commands = driver.start()
        (timer,) = commands.timers
        item = only(commands)
        while item.name != "scan":
            item = only(driver.complete(item))
        asked = driver.fire(timer)
        assert asked.cancelled == (item.seq,)
        after = driver.complete(item)
        assert after.names == ["abort"]
        abort = only(after)
        assert (abort.argument.stage, abort.argument.status) == ("scan", "timed_out")
        finish = only(driver.complete(abort))
        assert (finish.name, finish.argument.status) == ("finish", "timed_out")
        assert driver.complete(finish).completed == StageResult(RUN_ID, "finish", None, "timed_out")

    scenario(body)


def test_the_timer_firing_when_the_stage_ends_as_cancelled_also_times_out() -> None:
    def body(driver: Driver) -> None:
        commands = driver.start()
        (timer,) = commands.timers
        item = only(commands)
        while item.name != "verify":
            item = only(driver.complete(item))
        driver.fire(timer)
        abort = only(driver.cancelled(item))
        assert (abort.name, abort.argument.status) == ("abort", "timed_out")

    scenario(body)


# ---------------------------------------------------------------- failures


def test_an_activity_failure_aborts_then_finishes_naming_the_stage() -> None:
    def body(driver: Driver) -> None:
        scan, _ = advance_to(driver, "scan")
        after = driver.fail(scan)
        assert after.names == ["abort"]
        abort = only(after)
        assert (abort.argument.stage, abort.argument.status) == ("scan", "failed")
        finish = only(driver.complete(abort))
        assert (finish.name, finish.argument.status) == ("finish", "failed")

    scenario(body)


def test_a_refusal_is_published_by_abort_and_ends_the_attempt_failed() -> None:
    def body(driver: Driver) -> None:
        prepare, _ = advance_to(driver, "prepare")
        reason = digest("the stored reason")
        after = driver.answer(prepare, StageResult(RUN_ID, "prepare", reason, REFUSED))
        abort = only(after)
        assert abort.name == "abort"
        assert abort.argument == StageResult(RUN_ID, "prepare", reason, REFUSED)
        finish = only(driver.complete(abort))
        assert finish.name == "finish"
        assert finish.argument == StageResult(RUN_ID, "prepare", None, "failed")
        assert driver.complete(finish).completed == StageResult(RUN_ID, "finish", None, "failed")

    scenario(body)


def test_a_refusal_of_a_replaced_attempt_is_not_published() -> None:
    def body(driver: Driver) -> None:
        prepare, _ = advance_to(driver, "prepare")
        driver.request_cancel()
        abort = only(driver.complete(prepare, status=REFUSED))
        assert abort.argument == StageResult(RUN_ID, "prepare", None, "superseded")
        finish = only(driver.complete(abort))
        assert finish.argument.status == "superseded"

    scenario(body)


def test_only_prepare_can_refuse() -> None:
    def body(driver: Driver) -> None:
        scan, _ = advance_to(driver, "scan")
        abort = only(driver.complete(scan, status=REFUSED))
        assert abort.argument == StageResult(RUN_ID, "scan", digest("prepare"), "failed")

    scenario(body)


def test_a_failed_abort_does_not_stop_finish() -> None:
    def body(driver: Driver) -> None:
        scan, _ = advance_to(driver, "scan")
        abort = only(driver.fail(scan))
        after = driver.fail(abort)
        assert after.names == ["finish"]

    scenario(body)


def test_an_answer_for_another_stage_fails_the_run() -> None:
    def body(driver: Driver) -> None:
        scan, _ = advance_to(driver, "scan")
        after = driver.answer(scan, StageResult(RUN_ID, "gate", digest("x"), "completed"))
        abort = only(after)
        assert (abort.name, abort.argument.status) == ("abort", "failed")

    scenario(body)
