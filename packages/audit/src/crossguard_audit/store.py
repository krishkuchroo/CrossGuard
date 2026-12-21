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

import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final, Protocol

from crossguard_contracts import AuditEvent

from .errors import AuditError, ChainFinishedError, EmptyChainError, ReservedChainError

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


@dataclass
class _ChainState:
    """Mutable cache row of one chain, as ``audit_chains`` holds it."""

    next_seq: int = 0
    head_hash: str | None = None
    head_event_id: str | None = None
    finished: bool = False
    ledger_seq: int | None = None


class MemoryChainStore:
    """A ``ChainStore`` in process memory: tests and in-process use, no file.

    It behaves like ``SqliteChainStore``: same errors, same ordering, same idempotent
    ``finish``, and nothing stored when a seal raises. One lock covers every public method.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state: dict[str, _ChainState] = {}
        self._rows: dict[str, list[tuple[str, str, str]]] = {}
        """Per chain, in seq order: ``(event_id, hash, stored)``."""

    def ensure_schema(self) -> None:
        return None

    def append(self, chain_id: str, seal: Seal) -> AuditEvent:
        if chain_id == LEDGER_CHAIN_ID:
            raise ReservedChainError(f"chain {LEDGER_CHAIN_ID!r} is written only by finish")
        with self._lock:
            state = self._state.get(chain_id, _ChainState())
            if state.finished:
                raise ChainFinishedError(f"chain {chain_id!r} is finished")
            event = seal(state.next_seq, state.head_hash)
            check_sealed(event, chain_id=chain_id, seq=state.next_seq, prev_hash=state.head_hash)
            self._store(chain_id, state, event)
            return event

    def _store(self, chain_id: str, state: _ChainState, event: AuditEvent) -> None:
        self._rows.setdefault(chain_id, []).append(
            (str(event.event_id), event.hash, event.to_stored_json())
        )
        state.next_seq = event.seq + 1
        state.head_hash = event.hash
        state.head_event_id = str(event.event_id)
        self._state[chain_id] = state

    def finish(self, chain_id: str, seal_ledger_entry: LedgerSeal) -> AuditEvent:
        if chain_id == LEDGER_CHAIN_ID:
            raise ReservedChainError(f"chain {LEDGER_CHAIN_ID!r} cannot be finished")
        with self._lock:
            state = self._state.get(chain_id)
            head = None if state is None else _head_of(chain_id, state)
            if state is None or head is None:
                raise EmptyChainError(f"chain {chain_id!r} is unknown or has no events")
            if head.finished:
                if state.ledger_seq is None:
                    raise AuditError(f"chain {chain_id!r} is finished but has no ledger seq")
                existing = self._rows[LEDGER_CHAIN_ID][state.ledger_seq][2]
                return AuditEvent.model_validate_json(existing)
            head_stored = self._rows[chain_id][head.seq][2]
            ledger = self._state.get(LEDGER_CHAIN_ID, _ChainState())
            entry = seal_ledger_entry(head, head_stored, ledger.next_seq, ledger.head_hash)
            check_sealed(
                entry, chain_id=LEDGER_CHAIN_ID, seq=ledger.next_seq, prev_hash=ledger.head_hash
            )
            self._store(LEDGER_CHAIN_ID, ledger, entry)
            state.finished = True
            state.ledger_seq = entry.seq
            return entry

    def chain_ids(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(c for c, rows in self._rows.items() if rows))

    def stored(self, chain_id: str) -> tuple[str, ...]:
        with self._lock:
            return tuple(row[2] for row in self._rows.get(chain_id, ()))

    def head(self, chain_id: str) -> ChainHead | None:
        with self._lock:
            state = self._state.get(chain_id)
            return None if state is None else _head_of(chain_id, state)


def _head_of(chain_id: str, state: _ChainState) -> ChainHead | None:
    if state.next_seq == 0 or state.head_hash is None or state.head_event_id is None:
        return None
    return ChainHead(
        chain_id=chain_id,
        seq=state.next_seq - 1,
        hash=state.head_hash,
        event_id=state.head_event_id,
        finished=state.finished,
    )
