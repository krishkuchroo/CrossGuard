"""DecisionRecord: the "why", written by code for every decision (spec 5.1)."""

from __future__ import annotations

from enum import StrEnum
from uuid import UUID

from pydantic import Field

from ._base import Contract, LineRange, NonEmptyStr, VersionedContract
from .verdict import PatchProposal


class SubjectKind(StrEnum):
    RUN = "run"
    FINDING = "finding"
    TOOL_CALL = "tool_call"


class Subject(Contract):
    kind: SubjectKind
    id: NonEmptyStr


class Location(Contract):
    file: NonEmptyStr
    lines: LineRange


class Evidence(Location):
    quote: str | None = Field(
        default=None,
        description="For human display only. Never set for secret findings.",
    )


class Check(Contract):
    name: NonEmptyStr
    passed: bool
    detail: str = ""


class CheckResult(Contract):
    """A check as an agent may see it: no free text."""

    name: NonEmptyStr
    passed: bool


class DecisionRecord(VersionedContract):
    """Written for every gate conclusion, finding resolution and policy decision."""

    decision: NonEmptyStr = Field(
        description="A Conclusion, Resolution or PolicyOutcome value, by subject kind."
    )
    rule_id: NonEmptyStr = Field(description="The table row or policy rule that produced it.")
    subject: Subject
    evidence: list[Evidence] = Field(default_factory=list[Evidence])
    checks: list[Check] = Field(default_factory=list[Check])
    would_change_if: str
    model_id: str | None = None
    prompt_version: str | None = None
    accepted_patch: PatchProposal | None = None
    requires_person: bool = False
    audit_event_id: UUID

    def agent_copy(self) -> AgentDecisionRecord:
        """The copy a coding agent may fetch: code-written fields only.

        No quotes and no model prose. A patch on a path that needs a person is
        withheld by the caller setting ``requires_person``.
        """
        return AgentDecisionRecord(
            decision=self.decision,
            rule_id=self.rule_id,
            subject=self.subject,
            locations=[Location(file=e.file, lines=e.lines) for e in self.evidence],
            checks=[CheckResult(name=c.name, passed=c.passed) for c in self.checks],
            accepted_patch=None if self.requires_person else self.accepted_patch,
            requires_person=self.requires_person,
            audit_event_id=self.audit_event_id,
        )


class AgentDecisionRecord(VersionedContract):
    """Enums, ids, locations, check results, and an accepted patch or ``requires_person``."""

    decision: NonEmptyStr
    rule_id: NonEmptyStr
    subject: Subject
    locations: list[Location] = Field(default_factory=list[Location])
    checks: list[CheckResult] = Field(default_factory=list[CheckResult])
    accepted_patch: PatchProposal | None = None
    requires_person: bool = False
    audit_event_id: UUID
