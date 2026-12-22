"""The model stage of the load test: a worker on the llm queue whose model is a fixed answer.

It is put together as ``crossguard worker`` does it and runs the same start checks. It asks no
model and needs no model token. It has never run against a Temporal server.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import Final

import httpx

from crossguard_contracts import Provider, Verdict
from crossguard_pipeline import LLMError, LLMErrorKind, LLMRequest, LLMResponse
from crossguard_worker.config import WorkerConfig

_LOG = logging.getLogger("crossguard_loadtest.stub_model")

MODEL_ID: Final = "loadtest-stub"
ANSWER: Final = Verdict().model_dump_json()


class Unreachable(Exception):
    """The Temporal server could not be reached; the message names the address only."""


class StubModel:
    """Waits ``delay`` seconds, then gives one empty verdict; other purposes are unavailable."""

    def __init__(self, delay: float, on_call: Callable[[], None]) -> None:
        self._delay = delay
        self._on_call = on_call

    @property
    def provider(self) -> Provider:
        return Provider.OLLAMA  # the field is required; ``model_id`` says that this is a stub

    def complete(self, request: LLMRequest) -> LLMResponse:
        try:
            self._on_call()
        except Exception as exc:
            _LOG.warning("a call was not counted error=%s", type(exc).__name__)
        time.sleep(self._delay)
        if request.purpose != "verdict":
            raise LLMError(LLMErrorKind.UNAVAILABLE, "the stub model answers verdicts only")
        return LLMResponse(raw_output=ANSWER, model_id=MODEL_ID, provider=self.provider)


def counter(fake_url: str | None) -> Callable[[], None]:
    """Tells the fake GitHub of each call, so that the report can say how many there were."""

    def count() -> None:
        if fake_url is not None:
            address = f"{fake_url.rstrip('/')}/_fake/model-calls"
            httpx.post(address, timeout=5.0, trust_env=False).raise_for_status()

    return count


async def serve(config: WorkerConfig, model: StubModel) -> None:
    """One worker on the llm queue until it is stopped."""
    from temporalio.worker import Worker

    from crossguard_api.ports import PortsFactory
    from crossguard_ops.telemetry import build_telemetry
    from crossguard_worker.activities import ReviewActivities
    from crossguard_worker.config import build_queue_deps
    from crossguard_worker.messages import QUEUE_NAMES
    from crossguard_worker.serving import connect_client, worker_options

    telemetry = build_telemetry("crossguard-worker", config.otlp_endpoint)
    try:
        try:
            client = await connect_client(
                config.temporal_address,
                config.namespace,
                config.otlp_endpoint,
                telemetry.instance_id,
            )
        except Exception:
            raise Unreachable(f"cannot reach Temporal at {config.temporal_address}") from None
        ports = PortsFactory(llm=lambda: model)
        deps = build_queue_deps(config, "llm", ports=ports, telemetry=telemetry)
        options = worker_options(
            ReviewActivities(deps).for_queue("llm"), config.max_concurrent_activities
        )
        await Worker(client, task_queue=QUEUE_NAMES["llm"], **options).run()
    finally:
        telemetry.shutdown()
