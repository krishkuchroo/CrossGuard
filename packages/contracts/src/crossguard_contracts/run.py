"""The run record: the result of one run attempt, complete enough to evaluate from.

Evaluation code reads this and nothing pipeline-internal.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Self

from pydantic import Field, model_validator

from ._base import Conclusion, Contract, NonEmptyStr, Sha256Hex, VersionedContract
from .decision import DecisionRecord
from .finding import Finding
from .manifest import EscalationTrigger, GateMode
from .verdict import VerdictEnvelope


class RunAttempt(Contract):
    """Identifies one run attempt: ``pr:{repo}:{pr}:{head_sha}:{attempt}``."""

    repo: NonEmptyStr
    pr_number: int = Field(ge=1)
    head_sha: NonEmptyStr
    attempt: int = Field(ge=1)


class IneligibleReason(StrEnum):
    """Why the model and patch-sandbox stages may not run (spec 5.2 step 1)."""

    INSTALLATION_NOT_ALLOWLISTED = "installation_not_allowlisted"
    REPOSITORY_NOT_ALLOWLISTED = "repository_not_allowlisted"
    AUTHOR_NOT_ALLOWLISTED = "author_not_allowlisted"
    HEAD_REPO_DIFFERS = "head_repo_differs"
    OTHER_WRITE_COLLABORATOR = "other_write_collaborator"
    NOT_EVALUATED = "not_evaluated"
    """The facts could not be read, or the rules were not applied. Fails closed."""


class Eligibility(Contract):
    """Whether the model and patch-sandbox stages may run for this pull request."""

    eligible: bool
    reasons: list[IneligibleReason] = Field(default_factory=list[IneligibleReason])

    @model_validator(mode="after")
    def _reasons_explain_ineligibility(self) -> Self:
        if self.eligible == bool(self.reasons):
            raise ValueError("eligible means no reasons; ineligible means at least one")
        return self


class AnalysisNotObtainedReason(StrEnum):
    """Why a run holds no model verdict (spec 5.2 steps 4, 5 and 8)."""

    NOT_CALLED_FOR = "not_called_for"
    """No escalation trigger fired. Nothing is missing."""
    INELIGIBLE = "ineligible"
    """A trigger fired, and the pull request is not eligible for the model stage."""
    PROVIDER_FAILED = "provider_failed"
    """A trigger fired, and every provider failed after recovery."""
    TIME_BUDGET_EXHAUSTED = "time_budget_exhausted"
    """A trigger fired, and the run's time limit ended the wait."""


class RunRecord(VersionedContract):
    """The result of one run attempt."""

    run_id: NonEmptyStr
    run: RunAttempt
    gate_mode: GateMode
    would_conclude: Conclusion = Field(description="The conclusion the gate table computes.")
    published_conclusion: Conclusion = Field(
        description="Differs from would_conclude only in shadow mode, where it is neutral."
    )
    eligibility: Eligibility
    triggers_fired: list[EscalationTrigger] = Field(
        default_factory=list[EscalationTrigger],
        description="Empty means model analysis was not called for.",
    )
    analysis_obtained: bool
    analysis_not_obtained_reason: AnalysisNotObtainedReason | None = Field(
        description="Null exactly when analysis_obtained is true."
    )
    verdict_envelopes: list[VerdictEnvelope] = Field(default_factory=list[VerdictEnvelope])
    ungrounded_count: int = Field(
        default=0, ge=0, description="Model claims dropped by the grounding check (C1)."
    )
    findings: list[Finding] = Field(default_factory=list[Finding])
    decisions: list[DecisionRecord] = Field(default_factory=list[DecisionRecord])
    files_not_analysed: list[str] = Field(
        default_factory=list[str],
        description="Non-Python files on production surfaces: listed, not findings.",
    )
    ledger_head: Sha256Hex | None = Field(
        default=None,
        description="Head of the audit ledger chain when the record was written, if known.",
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.analysis_obtained == (self.analysis_not_obtained_reason is not None):
            raise ValueError("analysis_not_obtained_reason is null exactly when analysis_obtained")
        called_for = bool(self.triggers_fired)
        if self.analysis_obtained and not (called_for and self.eligibility.eligible):
            raise ValueError("analysis is obtained only for an eligible run with a trigger fired")
        not_called = self.analysis_not_obtained_reason is AnalysisNotObtainedReason.NOT_CALLED_FOR
        if not self.analysis_obtained and called_for == not_called:
            raise ValueError("not_called_for is the reason exactly when no trigger fired")
        if self.gate_mode is GateMode.SHADOW:
            if self.published_conclusion is not Conclusion.NEUTRAL:
                raise ValueError("in shadow mode the published conclusion is neutral")
        elif self.published_conclusion is not self.would_conclude:
            raise ValueError("in enforce mode the published conclusion is would_conclude")
        return self
