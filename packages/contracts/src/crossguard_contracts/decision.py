"""DecisionRecord: the "why", written by code for every decision (spec 5.1)."""

from __future__ import annotations

from enum import StrEnum
from typing import Self
from uuid import UUID

from pydantic import Field, model_validator

from ._base import Conclusion, Contract, Identifier, LineRange, NonEmptyStr, VersionedContract
from .commands import Waiver
from .finding import Resolution
from .policy import PolicyOutcome
from .verdict import PatchProposal


class SubjectKind(StrEnum):
    RUN = "run"
    FINDING = "finding"
    TOOL_CALL = "tool_call"


DECISION_ENUM_BY_SUBJECT: dict[SubjectKind, type[Conclusion | Resolution | PolicyOutcome]] = {
    SubjectKind.RUN: Conclusion,
    SubjectKind.FINDING: Resolution,
    SubjectKind.TOOL_CALL: PolicyOutcome,
}
"""The enum ``decision`` is drawn from, by what the record is about."""


class Subject(Contract):
    """What a decision is about: a run id, a finding id or a tool-call id."""

    kind: SubjectKind
    id: Identifier


class Location(Contract):
    file: NonEmptyStr
    lines: LineRange


class Evidence(Location):
    quote: str | None = Field(
        default=None,
        description="For human display only. Never set for secret findings.",
    )


class Check(Contract):
    name: Identifier
    passed: bool
    detail: str = ""


class CheckResult(Contract):
    """A check as an agent may see it: no free text."""

    name: Identifier
    passed: bool


class PatchRelease(StrEnum):
    """Who may apply an accepted patch."""

    AGENT = "agent"
    """A harness-governed agent may apply it as its own commit."""
    PERSON_ONLY = "person_only"
    """It touches ``human_approval_paths``: withheld from the agent's copy."""


def _check_decision(decision: object, subject: Subject) -> None:
    expected = DECISION_ENUM_BY_SUBJECT[subject.kind]
    if not isinstance(decision, expected):
        raise ValueError(f"a decision about a {subject.kind.value} is a {expected.__name__} value")


class DecisionRecord(VersionedContract):
    """Written for every gate conclusion, finding resolution and policy decision.

    ``audit_event_id`` is the id of the decision's audit event. The audit sink
    mints that id when the event is emitted, so the event is emitted first and
    the record is built from what the sink returns.
    """

    decision: Conclusion | Resolution | PolicyOutcome = Field(
        description="A Conclusion for a run, a Resolution for a finding, a PolicyOutcome "
        "for a tool call."
    )
    rule_id: Identifier = Field(description="The table row or policy rule that produced it.")
    subject: Subject
    evidence: list[Evidence] = Field(default_factory=list[Evidence])
    checks: list[Check] = Field(default_factory=list[Check])
    would_change_if: str
    model_id: str | None = None
    prompt_version: str | None = None
    accepted_patch: PatchProposal | None = Field(
        default=None, description="A patch that passed every acceptance check."
    )
    patch_release: PatchRelease | None = Field(
        default=None,
        description="Required with accepted_patch, and absent without it. There is no default.",
    )
    suggested_patch: PatchProposal | None = Field(
        default=None,
        description=(
            "A patch with no deterministic check available: shown to people as an "
            "unverified suggestion, never copied to an agent."
        ),
    )
    waiver: Waiver | None = Field(
        default=None,
        description="The accepted approval or waiver. Person-written; never copied to an agent.",
    )
    audit_event_id: UUID = Field(description="Minted by the audit sink.")

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _check_decision(self.decision, self.subject)
        if (self.accepted_patch is None) != (self.patch_release is None):
            raise ValueError("accepted_patch and patch_release are set together or not at all")
        if self.accepted_patch is not None and self.suggested_patch is not None:
            raise ValueError("a record carries an accepted patch or a suggestion, not both")
        return self

    def agent_copy(self) -> AgentDecisionRecord:
        """The copy a coding agent may fetch: code-written fields only.

        No quotes, no check detail, no ``would_change_if``, no model ids, no
        waiver and no unverified suggestion. A person-only patch is withheld and
        ``requires_person`` is set in its place.
        """
        person_only = self.patch_release is PatchRelease.PERSON_ONLY
        return AgentDecisionRecord(
            decision=self.decision,
            rule_id=self.rule_id,
            subject=self.subject,
            locations=[Location(file=e.file, lines=e.lines) for e in self.evidence],
            checks=[CheckResult(name=c.name, passed=c.passed) for c in self.checks],
            accepted_patch=None if person_only else self.accepted_patch,
            patch_release=self.patch_release,
            requires_person=person_only,
            audit_event_id=self.audit_event_id,
        )


class AgentDecisionRecord(VersionedContract):
    """Enums, ids, locations, check results, and an accepted patch or ``requires_person``."""

    decision: Conclusion | Resolution | PolicyOutcome
    rule_id: Identifier
    subject: Subject
    locations: list[Location] = Field(default_factory=list[Location])
    checks: list[CheckResult] = Field(default_factory=list[CheckResult])
    accepted_patch: PatchProposal | None = None
    patch_release: PatchRelease | None = Field(
        default=None, description="Set when the decision has an accepted patch."
    )
    requires_person: bool = Field(
        default=False,
        description="True exactly when the release is person_only; the patch is then absent.",
    )
    audit_event_id: UUID

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _check_decision(self.decision, self.subject)
        person_only = self.patch_release is PatchRelease.PERSON_ONLY
        if self.requires_person != person_only:
            raise ValueError("requires_person is true exactly when patch_release is person_only")
        if person_only and self.accepted_patch is not None:
            raise ValueError("a person_only patch never reaches an agent")
        if (self.accepted_patch is not None) != (self.patch_release is PatchRelease.AGENT):
            raise ValueError("a patch is present exactly when patch_release is agent")
        return self
