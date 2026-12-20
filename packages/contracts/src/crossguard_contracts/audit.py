"""AuditEvent: AgentTrace-style envelope with a decision surface (spec 5.1)."""

from __future__ import annotations

import hashlib
import json
import os
import time
from enum import StrEnum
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


class AuditEvent(VersionedContract):
    """One event on a hash chain. One chain per PR run attempt or harness session."""

    event_id: UUID = Field(description="UUIDv7.")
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
    body: dict[str, JsonValue] = Field(description="Redacted before write.")
    chain_id: NonEmptyStr
    seq: int = Field(ge=0)
    prev_hash: Sha256Hex | None = Field(description="Null only for the first event of a chain.")
    hash: Sha256Hex = Field(description="SHA-256 over the canonical JSON of the event without it.")
    links: list[ChainLink] = Field(default_factory=list[ChainLink])

    @field_validator("event_id")
    @classmethod
    def _is_uuid7(cls, value: UUID) -> UUID:
        if value.version != 7:
            raise ValueError("event_id must be a UUIDv7")
        return value

    def compute_hash(self) -> str:
        """The hash this event should carry."""
        return hash_event_fields(self.model_dump(mode="json", exclude={"hash"}))

    def hash_is_valid(self) -> bool:
        return self.hash == self.compute_hash()


def canonical_json(value: object) -> str:
    """Canonical JSON for hashing: sorted keys, no insignificant whitespace, UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def hash_event_fields(fields_without_hash: dict[str, object]) -> str:
    """SHA-256 over the canonical JSON of an event's JSON-mode fields, ``hash`` excluded."""
    return hashlib.sha256(canonical_json(fields_without_hash).encode("utf-8")).hexdigest()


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
