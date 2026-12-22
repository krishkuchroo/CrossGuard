"""The audit helper of one run: it describes the run's events for a sink."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from pydantic import JsonValue

from crossguard_contracts import AuditEvent, AuditEventDraft, Surface

from .ports import AuditSinkPort
from .types import ReviewContext


class RunAudit:
    """Describes this run's events. The sink numbers, hashes and stores them.

    Every event goes on the chain named by the run id and carries one trace id.
    An exception from the sink is never caught here: a run whose events cannot
    be stored must not go on as if they had been.
    """

    def __init__(self, ctx: ReviewContext, sink: AuditSinkPort, *, component: str) -> None:
        self._ctx = ctx
        self._sink = sink
        self._component = component
        self._trace_id = uuid4().hex

    @property
    def trace_id(self) -> str:
        return self._trace_id

    def emit(self, surface: Surface, body: dict[str, JsonValue]) -> AuditEvent:
        """Hand one event to the sink and return it as stored, with the id the sink minted."""
        pr = self._ctx.pr
        return self._sink.emit(
            AuditEventDraft(
                ts=datetime.now(UTC),
                surface=surface,
                trace_id=self._trace_id,
                span_id=uuid4().hex[:16],
                run_id=pr.run_id,
                repo=pr.repo,
                pr_number=pr.pr_number,
                commit_sha=pr.head_sha,
                component=self._component,
                body=body,
                chain_id=pr.run_id,
            )
        )

    def stage(self, name: str) -> None:
        """Record that a stage completed."""
        self.emit(Surface.OPERATIONAL, {"stage": name, "status": "completed"})
