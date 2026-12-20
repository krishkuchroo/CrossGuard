"""AuditEvent: AgentTrace-style envelope with a decision surface (spec 5.1).

Who does what
-------------
A component describes what happened in an ``AuditEventDraft``. The audit sink
turns the draft into an ``AuditEvent``: it redacts the body, then mints
``event_id``, assigns ``seq`` and ``prev_hash`` from the chain's state, and
computes ``hash``. Chain state lives in the sink and nowhere else, and redaction
always happens before hashing. ``seal_event`` is the one place the hash is made.

What is hashed and what is verified
-----------------------------------
``hash`` is SHA-256 over the canonical JSON of the event without ``hash``. The
sink stores ``AuditEvent.to_stored_json()`` once, at write time. Verification
(``verify_stored_event``, ``verify_stored_chain``) reads that stored text as
plain JSON and never passes it through these models, so a later change to a
model, a default or a serializer cannot make an old chain look broken or a
broken chain look sound.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import Sequence
from enum import StrEnum
from typing import cast
from uuid import UUID

from pydantic import AwareDatetime, Field, JsonValue, field_validator

from ._base import Contract, NonEmptyStr, Sha256Hex, VersionedContract


class Surface(StrEnum):
    OPERATIONAL = "operational"
    COGNITIVE = "cognitive"
    CONTEXTUAL = "contextual"
    DECISION = "decision"


class ChainLink(Contract):
    """A link to an event on another chain, for example PR run to harness session."""

    chain_id: NonEmptyStr
    event_id: UUID | None = None
    hash: Sha256Hex | None = None


class AuditEventDraft(VersionedContract):
    """An event as its author describes it, before the sink has placed it on a chain.

    It has no ``event_id``, ``seq``, ``prev_hash`` or ``hash``: the sink owns those.
    """

    ts: AwareDatetime
    surface: Surface
    trace_id: NonEmptyStr
    span_id: NonEmptyStr
    parent_span_id: str | None = None
    run_id: NonEmptyStr
    repo: NonEmptyStr
    pr_number: int | None = Field(default=None, ge=1)
    commit_sha: str | None = None
    component: NonEmptyStr
    body: dict[str, JsonValue] = Field(description="Redacted by the sink before it is hashed.")
    chain_id: NonEmptyStr = Field(description="One chain per PR run attempt or harness session.")
    links: list[ChainLink] = Field(default_factory=list[ChainLink])


class AuditEvent(AuditEventDraft):
    """One event on a hash chain, as the sink wrote it.

    ``event_id`` is minted by the sink. It is the id that
    ``DecisionRecord.audit_event_id`` and ``PolicyDecision.audit_event_id``
    refer to, so a decision's event is emitted before its record is built.
    """

    event_id: UUID = Field(description="UUIDv7, minted by the audit sink.")
    seq: int = Field(ge=0)
    prev_hash: Sha256Hex | None = Field(description="Null only for the first event of a chain.")
    hash: Sha256Hex = Field(description="SHA-256 over the canonical JSON of the event without it.")

    @field_validator("event_id")
    @classmethod
    def _is_uuid7(cls, value: UUID) -> UUID:
        if value.version != 7:
            raise ValueError("event_id must be a UUIDv7")
        return value

    def to_stored_json(self) -> str:
        """The canonical JSON a sink stores. Write it once; verify that text, not this model."""
        return canonical_json(self.model_dump(mode="json"))


def canonical_json(value: object) -> str:
    """Canonical JSON for hashing: sorted keys, no insignificant whitespace, UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def hash_event_fields(fields_without_hash: dict[str, object]) -> str:
    """SHA-256 over the canonical JSON of an event's JSON-mode fields, ``hash`` excluded."""
    return hashlib.sha256(canonical_json(fields_without_hash).encode("utf-8")).hexdigest()


def seal_event(
    draft: AuditEventDraft, *, seq: int, prev_hash: str | None, event_id: UUID | None = None
) -> AuditEvent:
    """Place an already-redacted draft on a chain. Called by audit sinks only.

    Mints the event id unless one is given, then computes the hash over every
    other field.
    """
    fields: dict[str, object] = draft.model_dump(mode="json")
    fields["event_id"] = str(event_id or new_event_id())
    fields["seq"] = seq
    fields["prev_hash"] = prev_hash
    fields["hash"] = hash_event_fields(fields)
    return AuditEvent.model_validate(fields)


def _stored_fields(stored: str) -> dict[str, object] | None:
    try:
        loaded: object = json.loads(stored)
    except ValueError:
        return None
    return cast("dict[str, object]", loaded) if isinstance(loaded, dict) else None


def verify_stored_event(stored: str) -> bool:
    """Whether stored event text carries the hash of its own other fields.

    Works on the stored JSON as written; no model is involved.
    """
    fields = _stored_fields(stored)
    if fields is None:
        return False
    claimed = fields.pop("hash", None)
    return isinstance(claimed, str) and claimed == hash_event_fields(fields)


def verify_stored_chain(stored_events: Sequence[str]) -> bool:
    """Whether stored events, in order, form one intact chain from ``seq`` 0.

    Each event's hash is right, sequence numbers run 0, 1, 2, ... with no gap,
    each ``prev_hash`` is the hash of the event before, and all share one
    ``chain_id``. An empty sequence is intact.
    """
    previous: object = None
    chain_id: object = None
    for seq, stored in enumerate(stored_events):
        fields = _stored_fields(stored)
        if fields is None or not verify_stored_event(stored):
            return False
        if seq == 0:
            chain_id = fields.get("chain_id")
        same_chain = fields.get("chain_id") == chain_id
        if fields.get("seq") != seq or fields.get("prev_hash") != previous or not same_chain:
            return False
        previous = fields["hash"]
    return True


def new_event_id() -> UUID:
    """A UUIDv7 (time-ordered). Python 3.12 has no ``uuid.uuid7``."""
    millis = time.time_ns() // 1_000_000
    rand = int.from_bytes(os.urandom(10), "big")
    rand_a = rand >> 68
    rand_b = rand & ((1 << 62) - 1)
    value = (
        ((millis & ((1 << 48) - 1)) << 80) | (0x7 << 76) | (rand_a << 64) | (0b10 << 62) | rand_b
    )
    return UUID(int=value)
