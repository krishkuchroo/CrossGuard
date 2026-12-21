"""The audit sink: ``emit(draft) -> AuditEvent`` over a durable ``ChainStore``.

The sink owns redaction (before hashing), the reserved-chain refusal, the set of chains
this instance has emitted to, and the ledger API. The store owns locking and storage; the
contracts own hashing (``seal_event``) and verification (``verify_stored_chain``).

The ledger is tamper-evident, not tamper-proof.
"""

from __future__ import annotations

import threading
from collections.abc import Callable

from crossguard_contracts import AuditEvent, AuditEventDraft, seal_event, verify_stored_chain

from .errors import AuditError, ReservedChainError
from .ledger import build_ledger_entry
from .redaction import redact_draft
from .store import LEDGER_CHAIN_ID, ChainStore

Redactor = Callable[[AuditEventDraft], AuditEventDraft]
"""Returns the draft with secrets removed from its body. Runs before hashing.

It lives here, not in ``redaction.py``, so the sink can import the default redactor
without a cycle.
"""


class LedgerAuditSink:
    """A durable sink that keeps the ``emit`` contract and records finished chains.

    It satisfies the pipeline's ``AuditSinkPort`` structurally. ``ledger_head()`` lives
    here because the port has no ledger reader; ``RunRecord.ledger_head`` is left for the
    pipeline lane to fill from it.
    """

    def __init__(self, store: ChainStore, redact: Redactor = redact_draft) -> None:
        self._store = store
        self._redact = redact
        self._lock = threading.Lock()
        self._open: dict[str, None] = {}
        store.ensure_schema()

    def emit(self, draft: AuditEventDraft) -> AuditEvent:
        """Redact, place on the draft's chain inside one store transaction, and return it."""
        if draft.chain_id == LEDGER_CHAIN_ID:
            raise ReservedChainError(f"chain {LEDGER_CHAIN_ID!r} is written only by finish")
        redacted = self._redact(draft)
        if redacted.chain_id != draft.chain_id:
            raise AuditError("a redactor must not change the chain id of a draft")

        def seal(seq: int, prev_hash: str | None) -> AuditEvent:
            return seal_event(redacted, seq=seq, prev_hash=prev_hash)

        event = self._store.append(redacted.chain_id, seal)
        with self._lock:
            self._open[redacted.chain_id] = None
        return event

    def chain_ids(self) -> tuple[str, ...]:
        return tuple(c for c in self._store.chain_ids() if c != LEDGER_CHAIN_ID)

    def stored(self, chain_id: str) -> tuple[str, ...]:
        """The canonical JSON of each event on one chain, as written."""
        return self._store.stored(chain_id)

    def head(self, chain_id: str) -> str | None:
        """The hash of the last event on a chain, or ``None`` for an empty chain."""
        found = self._store.head(chain_id)
        return None if found is None else found.hash

    def chain_is_intact(self, chain_id: str | None = None) -> bool:
        """Verify one chain, or every chain and the ledger chain, from the stored text."""
        ids = (*self.chain_ids(), LEDGER_CHAIN_ID) if chain_id is None else (chain_id,)
        return all(verify_stored_chain(self.stored(i)) for i in ids)

    def finish_chain(self, chain_id: str) -> AuditEvent:
        """Finish a chain and return its ledger entry; a repeat returns the same entry."""
        entry = self._store.finish(chain_id, build_ledger_entry)
        with self._lock:
            self._open.pop(chain_id, None)
        return entry

    def finish_open_chains(self) -> tuple[AuditEvent, ...]:
        """Finish every chain this sink emitted to and has not finished, in emission order."""
        with self._lock:
            pending = tuple(self._open)
        return tuple(self.finish_chain(c) for c in pending)

    def ledger_head(self) -> str | None:
        """The hash of the last ledger entry, or ``None`` when no chain is finished."""
        return self.head(LEDGER_CHAIN_ID)

    def ledger_stored(self) -> tuple[str, ...]:
        return self.stored(LEDGER_CHAIN_ID)
