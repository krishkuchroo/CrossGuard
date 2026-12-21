"""How a worker process is put together: the options every ``Worker`` is built with.

Never executed against a Temporal server. ``worker_options`` is the one place that sizes a
worker: the thread pool that runs its activities and ``max_concurrent_activities`` come from the
same number, so the worker cannot accept more activities than it has threads to run (the rest
would queue inside the worker past their ``schedule_to_start`` and ``start_to_close`` clocks).
Both ``crossguard serve`` (the github queue) and ``crossguard worker`` build their workers from it.

``connect_client`` is the only place that opens a connection to the server; tests replace it.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any, TypedDict

from temporalio.client import Client


class SizedExecutor(ThreadPoolExecutor):
    """A thread pool that remembers the number it was sized with."""

    def __init__(self, size: int) -> None:
        if size < 1:
            raise ValueError("a worker needs at least one activity thread")
        super().__init__(max_workers=size, thread_name_prefix="crossguard-activity")
        self.size = size


class WorkerOptions(TypedDict):
    """The keyword arguments of ``temporalio.worker.Worker`` this module decides."""

    activities: Sequence[Callable[..., Any]]
    activity_executor: SizedExecutor
    max_concurrent_activities: int


def worker_options(activities: Sequence[Callable[..., Any]], size: int) -> WorkerOptions:
    """Activities, their thread pool and the concurrency limit, all from ``size``."""
    return WorkerOptions(
        activities=list(activities),
        activity_executor=SizedExecutor(size),
        max_concurrent_activities=size,
    )


async def connect_client(address: str, namespace: str) -> Client:
    """Connect to the Temporal frontend at ``address``."""
    return await Client.connect(address, namespace=namespace)
