"""How a worker process is put together: the options every ``Worker`` is built with.

Never executed against a Temporal server. ``worker_options`` is the one place that sizes a
worker: the thread pool that runs its activities and ``max_concurrent_activities`` come from the
same number, so the worker cannot accept more activities than it has threads to run (the rest
would queue inside the worker past their ``schedule_to_start`` and ``start_to_close`` clocks).
Both ``crossguard serve`` (the github queue) and ``crossguard worker`` build their workers from it.

``connect_client`` is the only place that opens a connection to the server; tests replace it.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Final, TypedDict
from urllib.parse import urlsplit

from temporalio.client import Client
from temporalio.runtime import OpenTelemetryConfig, Runtime, TelemetryConfig

_LOG = logging.getLogger("crossguard_worker.serving")

METRICS_PORT: Final = 4317
"""The collector's gRPC port, which the Temporal SDK exports to; the services use HTTP."""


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


def metrics_telemetry(otlp_endpoint: str, instance_id: str | None) -> TelemetryConfig:
    """Temporal's own metrics to the collector's host, tagged with the process that sends them.

    Without the tag, several workers of one queue would write the same time series.
    """
    parts = urlsplit(otlp_endpoint)
    host = parts.hostname or ""
    host = f"[{host}]" if ":" in host else host
    return TelemetryConfig(
        metrics=OpenTelemetryConfig(
            url=f"{parts.scheme}://{host}:{METRICS_PORT}", durations_as_seconds=True
        ),
        global_tags={} if instance_id is None else {"service.instance.id": instance_id},
    )


def metrics_runtime(otlp_endpoint: str, instance_id: str | None) -> Runtime | None:
    """An SDK runtime that exports those metrics; a fault is logged and answers ``None``.

    The export has never run against a collector or a server.
    """
    try:
        return Runtime(telemetry=metrics_telemetry(otlp_endpoint, instance_id))
    except Exception as exc:
        _LOG.warning("Temporal's metrics are not exported error=%s", type(exc).__name__)
        return None


async def connect_client(
    address: str,
    namespace: str,
    otlp_endpoint: str | None = None,
    instance_id: str | None = None,
) -> Client:
    """Connect to the Temporal frontend at ``address``."""
    runtime = None if otlp_endpoint is None else metrics_runtime(otlp_endpoint, instance_id)
    return await Client.connect(address, namespace=namespace, runtime=runtime)
