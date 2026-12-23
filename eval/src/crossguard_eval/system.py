"""The interface to the system under test: all that it is told, and all that it answers."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Protocol, runtime_checkable

from pydantic import Field, StringConstraints

from crossguard_contracts import Provider, RunRecord

from .errors import EvalError
from .models import StoredModel
from .pinfile import NonEmpty

# No space, backtick, pipe or line break: a report shows these strings in code formatting.
Label = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,99}$")]
SystemName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,39}$")]
# Far above what one review can use, and small enough that the total of a run is a number.
_MOST = 10**12
_Total = Annotated[int, Field(ge=0, le=_MOST)]
_Amount = Annotated[float, Field(ge=0, le=_MOST)]


class ModelIdentity(StoredModel):
    provider: Provider
    model_id: Label
    prompt_version: Label


class SystemIdentity(StoredModel):
    """What is measured. It is fixed for a run and stands next to every number of the run."""

    name: SystemName
    version: Label = Field(description="Of the code that is measured.")
    rule_revision: Label
    model: ModelIdentity | None = Field(description="Null for a system without a model step.")
    has_gate: bool = Field(description="Whether resolutions and conclusions come from a gate.")


class ChangeStatus(StrEnum):
    ADDED = "added"
    MODIFIED = "modified"
    REMOVED = "removed"


class ChangedFile(StoredModel):
    path: NonEmpty
    status: ChangeStatus


@dataclass(frozen=True)
class PullRequestMaterial:
    """One pull request, as a system gets it.

    It says nothing about what is expected: no case id, kind of suite, tag, label, finding or
    category. A system that saw one of them could score well without finding anything. The names of
    the directories are neutral, and the number does not follow the case id. What the source itself
    says, in a path or in a file, stays as it is.
    """

    repo: str
    number: int
    attempt: int
    base_sha: str
    head_sha: str
    base_dir: Path
    head_dir: Path
    diff: bytes
    changed_files: tuple[ChangedFile, ...]
    # The security-arch.yaml of the default branch.
    manifest: bytes | None


class StageUsage(StoredModel):
    """What one stage used. ``RunRecord`` does not hold it. An absent value was not stated."""

    stage: Label
    calls: _Total | None = Field(default=None, description="Of a model, the failed ones too.")
    input_tokens: _Total | None = None
    output_tokens: _Total | None = None
    api_equivalent_usd: _Amount | None = None
    seconds: _Amount | None = None


@dataclass(frozen=True)
class Review:
    record: RunRecord
    usage: tuple[StageUsage, ...] = ()


class System(Protocol):
    @property
    def identity(self) -> SystemIdentity: ...

    def review(self, pull_request: PullRequestMaterial) -> Review: ...


@runtime_checkable
class KeepsAudit(Protocol):
    """A system that writes an audit store. It is told where, once, before its first review."""

    def keep_audit(self, path: Path) -> None: ...


class SystemPaused(EvalError):
    """Raised by a system that cannot answer now but can later.

    For example when a usage limit is reached or the provider is down. The case stays open.
    """


class SystemNotConnected(EvalError):
    """The system is known by name, but the environment does not say what is behind it."""
