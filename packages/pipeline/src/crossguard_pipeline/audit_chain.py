"""An in-memory audit sink: the reference for what every audit sink does.

A sink receives drafts and owns everything that makes them a chain. For each
draft it redacts the body, mints the event id, assigns the next ``seq`` and the
``prev_hash`` of that draft's chain, computes the hash, stores the canonical
JSON once, and returns the finished event.

The event id is minted here, by the sink. It is the id that
``DecisionRecord.audit_event_id`` refers to, so a stage emits a decision's
event first and builds the record from the event the sink returns.

The one-shot driver, the tests and the fakes use this class. A durable sink
(Postgres, with the ledger chain on top) keeps the same ``emit`` contract.
"""

from __future__ import annotations

from collections.abc import Callable

from crossguard_contracts import AuditEvent, AuditEventDraft, seal_event, verify_stored_chain

Redactor = Callable[[AuditEventDraft], AuditEventDraft]
"""Returns the draft with secrets removed from its body. Runs before hashing."""


def no_redaction(draft: AuditEventDraft) -> AuditEventDraft:
    """Placeholder redactor: the real one is not built yet."""
    return draft


class InMemoryAuditSink:
    """Keeps every chain in memory, keyed by ``chain_id``."""

    def __init__(self, redact: Redactor = no_redaction) -> None:
        self._redact = redact
        self._stored: dict[str, list[str]] = {}
        self._heads: dict[str, str] = {}
        self.events: list[AuditEvent] = []
        """Every event in the order emitted, across chains."""

    def emit(self, draft: AuditEventDraft) -> AuditEvent:
        """Redact, place on the draft's chain, store, and return the finished event."""
        redacted = self._redact(draft)
        chain = self._stored.setdefault(redacted.chain_id, [])
        event = seal_event(redacted, seq=len(chain), prev_hash=self._heads.get(redacted.chain_id))
        chain.append(event.to_stored_json())
        self._heads[event.chain_id] = event.hash
        self.events.append(event)
        return event

    def chain_ids(self) -> tuple[str, ...]:
        return tuple(self._stored)

    def stored(self, chain_id: str) -> tuple[str, ...]:
        """The canonical JSON of each event on one chain, as written."""
        return tuple(self._stored.get(chain_id, ()))

    def head(self, chain_id: str) -> str | None:
        """The hash of the last event on a chain, or ``None`` for an empty chain."""
        return self._heads.get(chain_id)

    def chain_is_intact(self, chain_id: str | None = None) -> bool:
        """Verify one chain, or every chain, from the stored JSON."""
        ids = self.chain_ids() if chain_id is None else (chain_id,)
        return all(verify_stored_chain(self.stored(i)) for i in ids)
