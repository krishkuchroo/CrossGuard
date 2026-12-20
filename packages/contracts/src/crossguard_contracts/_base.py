"""Base classes and shared primitives for every contract."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

SCHEMA_VERSION: Literal["1"] = "1"

Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
"""A lower-case hex SHA-256 digest."""

NonEmptyStr = Annotated[str, StringConstraints(min_length=1)]

Identifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_][A-Za-z0-9_.:/@+-]{0,255}$")]
"""An id written by code: no whitespace, no markup characters, at most 256 characters.

Wide enough for a run id (``pr:{repo}:{pr}:{head_sha}:{attempt}``), a finding id,
a tool-call id, a rule id and a check name.
"""

FindingId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")]
"""A finding id. It is parsed out of pull-request comments (``/crossguard waive <id> ...``),
so it holds no whitespace and nothing a comment parser could read as a separator."""

CweId = Annotated[str, StringConstraints(pattern=r"^CWE-\d+$")]


class Contract(BaseModel):
    """Base for nested contract parts: unknown fields are rejected."""

    model_config = ConfigDict(
        extra="forbid",
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        validate_assignment=True,
    )


class VersionedContract(Contract):
    """Base for every top-level contract: carries ``schema_version``."""

    schema_version: Literal["1"] = SCHEMA_VERSION


class LineRange(Contract):
    """An inclusive, 1-based range of lines in one file."""

    start: int = Field(ge=1)
    end: int = Field(ge=1)

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.end < self.start:
            raise ValueError("end must not be before start")
        return self


class Severity(StrEnum):
    """Normalised severity, assigned from the severity map."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Conclusion(StrEnum):
    """The Check Run conclusions the gate can produce."""

    SUCCESS = "success"
    FAILURE = "failure"
    NEUTRAL = "neutral"
    ACTION_REQUIRED = "action_required"


class Provider(StrEnum):
    """Model backends (spec 5.6)."""

    CLAUDE_SUBSCRIPTION = "claude_subscription"
    OLLAMA = "ollama"
    ANTHROPIC_API = "anthropic_api"
