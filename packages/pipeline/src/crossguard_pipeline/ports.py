"""Ports: everything the pipeline needs from outside itself.

The stages import nothing from Temporal, FastAPI or any provider SDK. A driver
supplies implementations of these four protocols.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Literal, Protocol, runtime_checkable

from crossguard_contracts import (
    AuditEvent,
    AuditEventDraft,
    Conclusion,
    Finding,
    PatchProposal,
    ProofTest,
    Provider,
)

from .types import PullRequestLocator, PullRequestRef


class LLMErrorKind(StrEnum):
    USAGE_LIMIT = "usage_limit"
    RATE_LIMIT = "rate_limit"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"


class LLMError(Exception):
    """A typed provider failure, so a run can wait and retry within its budget."""

    def __init__(self, kind: LLMErrorKind, message: str = "") -> None:
        super().__init__(message or kind.value)
        self.kind = kind


@dataclass(frozen=True)
class LLMRequest:
    purpose: Literal["verdict", "patch", "proof"]
    system_prompt: str
    input_text: str
    json_schema: dict[str, object]
    model_id: str
    seed: int | None = None
    timeout_s: float | None = None  # None: the provider's own default


@dataclass(frozen=True)
class LLMResponse:
    """Raw model output. The calling stage validates it against the schema."""

    raw_output: str
    model_id: str
    provider: Provider
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd_estimate: float | None = None


class LLMProvider(Protocol):
    @property
    def provider(self) -> Provider: ...

    def complete(self, request: LLMRequest) -> LLMResponse:
        """Return the model's raw output, or raise ``LLMError``."""
        ...


@dataclass(frozen=True)
class EligibilityFacts:
    """What the GitHub API says, recomputed inside every run."""

    installation_id: int | None
    repository_id: int
    author_id: int
    head_repo_id: int
    base_repo_id: int
    write_collaborator_ids: frozenset[int]


class GitHubPort(Protocol):
    def create_check_run(self, pr: PullRequestRef, name: str) -> int:
        """Create a Check Run ``in_progress`` on the head commit; return its id."""
        ...

    def conclude_check_run(self, check_run_id: int, conclusion: Conclusion, summary: str) -> None:
        """Complete the Check Run. ``summary`` is already escaped."""
        ...

    def eligibility_facts(self, pr: PullRequestRef) -> EligibilityFacts: ...

    def pull_request(self, locator: PullRequestLocator, *, attempt: int = 1) -> PullRequestRef:
        """Describe a pull request from the API, for entry points other than its webhook."""
        ...


@dataclass(frozen=True)
class PatchSandboxRequest:
    """``targets`` are the findings the proposal claims to fix, in full."""

    head_dir: Path | None
    default_branch_dir: Path | None
    proposal: PatchProposal
    targets: tuple[Finding, ...]
    proof: ProofTest | None = None


@dataclass(frozen=True)
class PatchSandboxResult:
    """What the sandbox observed. The stage decides what it means."""

    patch_applied: bool
    default_branch_tests_passed: bool
    proof_failed_before: bool | None = None
    proof_passed_after: bool | None = None
    exit_code: int = 0
    log_ref: str | None = None


class PatchSandboxPort(Protocol):
    def run(self, request: PatchSandboxRequest) -> PatchSandboxResult: ...


class AuditSinkPort(Protocol):
    """The sink owns chain state. Callers describe events; they never number or hash them."""

    def emit(self, draft: AuditEventDraft) -> AuditEvent:
        """Redact the draft, place it on its chain and return the finished event.

        The sink mints ``event_id``, which is what ``DecisionRecord.audit_event_id``
        refers to, and assigns ``seq``, ``prev_hash`` and ``hash``.
        """
        ...


@runtime_checkable
class LedgerHeadSource(Protocol):
    """A sink that also knows the audit ledger, the chain of finished chains."""

    def ledger_head(self) -> str | None:
        """The head of the ledger chain, or ``None`` while the ledger is empty.

        The ledger is ``crossguard:ledger`` in the audit package. It is a
        different chain from the run's own, so the hash of one of the run's
        events is never this value and never goes into ``RunRecord.ledger_head``.
        """
        ...


@dataclass(frozen=True)
class Ports:
    llm: LLMProvider
    github: GitHubPort
    sandbox: PatchSandboxPort
    audit: AuditSinkPort
