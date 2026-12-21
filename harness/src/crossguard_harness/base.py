"""Shared base types: the one error the launcher raises and the base for its models."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class HarnessError(Exception):
    """A refusal that names what was refused, why, and what would change it."""

    def __init__(self, message: str, *, remedy: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.remedy = remedy


class HarnessModel(BaseModel):
    """Frozen model that rejects unknown keys."""

    model_config = ConfigDict(extra="forbid", frozen=True)
