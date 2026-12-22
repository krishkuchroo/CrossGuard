"""The gate's audit events when the gate step can run more than once.

The gate emits its events while it builds the decision records, and each record takes the id of
the event the sink returns. A second try of the step therefore has to get the stored event of the
first one, or the chain would hold two events for one decision.

``GateEvents`` is the audit sink of one try. The gate emits its events in a fixed order, so the
events a first try stored are the beginning of what the next one emits. They are compared one by
one: the n-th event of this try takes the n-th stored gate event of the run when both say the
same, and is emitted only when there is no n-th stored event. Anything else is a
``DecisionConflict``: the store already names another decision, and neither a second event nor a
record that points at the wrong one may follow.

What is compared is the body as it is stored, so the sink's redaction runs on the draft first.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Final, Protocol

from crossguard_audit import redact_draft
from crossguard_contracts import AuditEvent, AuditEventDraft
from crossguard_ops.telemetry import SpanRef

STAGE: Final = "gate"


class DecisionConflict(Exception):
    """What is stored for this run says something else than this try. Another try cannot help."""


class ChainSink(Protocol):
    """What ``GateEvents`` needs from the audit sink."""

    def emit(self, draft: AuditEventDraft) -> AuditEvent: ...

    def stored(self, chain_id: str) -> tuple[str, ...]: ...


def _canonical(body: object) -> str:
    return json.dumps(body, sort_keys=True)


class GateEvents:
    """The audit sink of one try of the gate step (``AuditSinkPort``).

    ``leave_if_stopped`` is asked before every event: the gate can have caught a stop signal and
    turned a finding into its error row, and that must not be stored. ``place`` gives the trace
    fields.
    """

    def __init__(
        self,
        sink: ChainSink,
        chain_id: str,
        *,
        place: Callable[[], SpanRef],
        leave_if_stopped: Callable[[], None],
    ) -> None:
        self._sink = sink
        self._chain_id = chain_id
        self._place = place
        self._leave_if_stopped = leave_if_stopped
        self._stored = self._gate_events()
        self._used: list[AuditEvent] = []

    def _gate_events(self) -> list[AuditEvent]:
        events = [AuditEvent.model_validate_json(t) for t in self._sink.stored(self._chain_id)]
        return [event for event in events if event.body.get("stage") == STAGE]

    def emit(self, draft: AuditEventDraft) -> AuditEvent:
        self._leave_if_stopped()
        position = len(self._used)
        if position < len(self._stored):
            event = self._stored[position]
            if _canonical(event.body) != _canonical(redact_draft(draft).body):
                raise DecisionConflict("a stored gate event differs from this try's")
        else:
            place = self._place()
            event = self._sink.emit(
                draft.model_copy(
                    update={
                        "trace_id": place.trace_id,
                        "span_id": place.span_id,
                        "parent_span_id": place.parent_span_id,
                    }
                )
            )
        self._used.append(event)
        return event

    def check_stored(self) -> None:
        """Read the chain again: its gate events must be exactly those this try used, in order.

        This refuses a result when another try, still running past its time limit, stored events
        beside this one.
        """
        if [e.event_id for e in self._gate_events()] != [e.event_id for e in self._used]:
            raise DecisionConflict("the run's chain holds other gate events than this try's")
