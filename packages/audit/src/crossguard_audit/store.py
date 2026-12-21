"""The storage seam: what a chain store promises, and the value types it trades in.

``ChainStore`` owns the atomic parts of a durable audit sink: reading a chain's next
``seq`` and head hash, handing them to a seal callback, storing the sealed event once and
advancing the head, all while the chain is locked. The sink (``sink.py``) owns redaction
and the ledger entry's content; the contracts own hashing. A store never builds or hashes
an event itself.

``audit_chains`` rows (next_seq, head hash, finished flag) are a cache of derived state
used for locking and fast heads. Verification never trusts them.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Final, Protocol

from crossguard_contracts import AuditEvent

from .errors import AuditError

LEDGER_CHAIN_ID: Final = "crossguard:ledger"
"""The reserved chain id of the ledger chain: one entry per finished chain."""


@dataclass(frozen=True)
class ChainHead:
    """The last event of a chain. ``seq`` is the seq of that event, not the next one."""

    chain_id: str
    seq: int
    hash: str
    event_id: str
    finished: bool


Seal = Callable[[int, str | None], AuditEvent]
"""Called with ``(seq, prev_hash)`` while the chain is locked; returns the sealed event."""

LedgerSeal = Callable[[ChainHead, str, int, str | None], AuditEvent]
"""Called with a finished chain's head, that head event's stored text, the ledger seq and the
ledger prev_hash, while both chains are locked; returns the sealed ledger entry."""


class ChainStore(Protocol):
    """Atomic storage of hash chains. Every implementation follows this contract.

    ``append``: refuses ``LEDGER_CHAIN_ID`` with ``ReservedChainError`` (ledger entries only
    come from ``finish``) and a finished chain with ``ChainFinishedError``; creates the
    chain's state on first append; calls ``seal`` exactly once with the chain's next seq and
    head hash; stores ``event.to_stored_json()`` exactly once; advances the head; returns the
    event. If anything raises, nothing is stored.

    ``finish``: refuses ``LEDGER_CHAIN_ID`` with ``ReservedChainError``; raises
    ``EmptyChainError`` for an unknown or empty chain; when the chain is already finished it
    returns the existing ledger entry (found by ``audit_chains.ledger_seq``) and appends
    nothing; otherwise it reads the run chain first and the ledger chain second, calls
    ``seal_ledger_entry`` once, stores the entry on the ledger chain, marks the run chain
    finished with its ledger seq, and returns the entry.

    ``chain_ids`` lists every chain id present among stored events (ledger included), sorted,
    and never reads the cache. ``stored`` returns stored texts ordered by seq, ``()`` for an
    unknown chain. ``head`` reads the cache and returns ``None`` for an unknown or empty chain.
    """

    def ensure_schema(self) -> None: ...

    def append(self, chain_id: str, seal: Seal) -> AuditEvent: ...

    def finish(self, chain_id: str, seal_ledger_entry: LedgerSeal) -> AuditEvent: ...

    def chain_ids(self) -> tuple[str, ...]: ...

    def stored(self, chain_id: str) -> tuple[str, ...]: ...

    def head(self, chain_id: str) -> ChainHead | None: ...


def check_sealed(event: AuditEvent, *, chain_id: str, seq: int, prev_hash: str | None) -> None:
    """Raise ``AuditError`` when a seal callback returned an event not placed where asked."""
    if event.chain_id != chain_id or event.seq != seq or event.prev_hash != prev_hash:
        raise AuditError(
            f"seal returned an event for chain {event.chain_id!r} seq {event.seq}, "
            f"expected chain {chain_id!r} seq {seq} with the chain's head as prev_hash"
        )
