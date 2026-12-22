"""What Temporal says about waiting work: backlog per queue, and schedule-to-start per activity.

The two functions that read an answer were tested with messages built by hand. Nothing here has
run against a server; the development server may leave the statistics out.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterable, Sequence
from typing import Final

from temporalio.api.enums.v1 import TaskQueueType
from temporalio.api.history.v1 import HistoryEvent
from temporalio.api.taskqueue.v1 import TaskQueue
from temporalio.api.workflowservice.v1 import DescribeTaskQueueRequest, DescribeTaskQueueResponse
from temporalio.client import Client

from crossguard_worker.messages import QUEUE_NAMES

from .report import BacklogSample

SAMPLE_SECONDS: Final = 1.0
HISTORIES_AT_ONCE: Final = 8
WORKFLOW_TASKS: Final = "github (workflow tasks)"

_QUEUE_OF: Final = {name: key for key, name in QUEUE_NAMES.items()}
_WATCHED: Final = (
    *((key, name, TaskQueueType.TASK_QUEUE_TYPE_ACTIVITY) for key, name in QUEUE_NAMES.items()),
    (WORKFLOW_TASKS, QUEUE_NAMES["github"], TaskQueueType.TASK_QUEUE_TYPE_WORKFLOW),
)


def backlog_of(reply: DescribeTaskQueueResponse, at: float) -> BacklogSample | None:
    """The sample in ``reply``, or ``None`` when the server sent no statistics."""
    if not reply.HasField("stats"):
        return None
    return BacklogSample(
        at=at,
        count=reply.stats.approximate_backlog_count,
        age=reply.stats.approximate_backlog_age.ToTimedelta().total_seconds(),
    )


def schedule_to_start(events: Iterable[HistoryEvent]) -> tuple[list[tuple[str, float]], int]:
    """``(queue, seconds)`` for each activity whose first try is in the history, and how many
    were left out.

    A history keeps the last try only, and the time before a second try contains the first one
    and the wait after it. So a retried activity is left out and counted.
    """
    scheduled: dict[int, tuple[str, float]] = {}
    waits: list[tuple[str, float]] = []
    left_out = 0
    for event in events:
        at = event.event_time.ToNanoseconds() / 1e9
        if event.HasField("activity_task_scheduled_event_attributes"):
            queue = event.activity_task_scheduled_event_attributes.task_queue.name
            scheduled[event.event_id] = (_QUEUE_OF.get(queue, "other"), at)
        elif event.HasField("activity_task_started_event_attributes"):
            started = event.activity_task_started_event_attributes
            origin = scheduled.get(started.scheduled_event_id)
            if origin is None or started.attempt != 1:
                left_out += 1
            else:
                waits.append((origin[0], at - origin[1]))
    return waits, left_out


class BacklogWatch:
    """Asks for the backlog of every queue once a second until its task is cancelled."""

    def __init__(self, client: Client) -> None:
        self._client = client
        self.samples: dict[str, list[BacklogSample]] = {label: [] for label, _, _ in _WATCHED}
        self.missed = 0
        """Questions that failed or brought no statistics."""

    async def ask(self, label: str, name: str, kind: TaskQueueType.ValueType, at: float) -> None:
        try:
            reply = await self._client.workflow_service.describe_task_queue(
                DescribeTaskQueueRequest(
                    namespace=self._client.namespace,
                    task_queue=TaskQueue(name=name),
                    task_queue_type=kind,
                    report_stats=True,
                )
            )
            found = backlog_of(reply, at)
        except Exception:
            found = None
        if found is None:
            self.missed += 1
        else:
            self.samples[label].append(found)

    async def once(self, begun: float) -> None:
        at = time.monotonic() - begun
        await asyncio.gather(*(self.ask(*watched, at) for watched in _WATCHED))

    async def run(self) -> None:
        begun = time.monotonic()
        while True:
            await self.once(begun)
            await asyncio.sleep(SAMPLE_SECONDS)


async def read_histories(
    client: Client, run_ids: Sequence[str]
) -> tuple[dict[str, list[float]], int, int]:
    """Waits by queue, activities left out, and workflows whose history could not be read."""
    waits: dict[str, list[float]] = {}
    left_out = unread = 0
    turn = asyncio.Semaphore(HISTORIES_AT_ONCE)

    async def read(run_id: str) -> None:
        nonlocal left_out, unread
        async with turn:
            try:
                handle = client.get_workflow_handle(run_id)
                events = [event async for event in handle.fetch_history_events()]
            except Exception:
                unread += 1
                return
        found, skipped = schedule_to_start(events)
        left_out += skipped
        for queue, seconds in found:
            waits.setdefault(queue, []).append(seconds)

    await asyncio.gather(*(read(run_id) for run_id in run_ids))
    return waits, left_out, unread
