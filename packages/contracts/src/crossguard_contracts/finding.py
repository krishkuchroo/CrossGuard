"""Finding and the run record (spec 5.1)."""

from __future__ import annotations

from enum import StrEnum

from pydantic import AliasChoices, Field

from ._base import Conclusion, Contract, LineRange, NonEmptyStr, Severity, VersionedContract
from .decision import DecisionRecord
from .manifest import GateMode


class FindingSource(StrEnum):
    SCANNER = "scanner"
    MANIFEST_CHECK = "manifest_check"
    COVERAGE = "coverage"
    LLM = "llm"


class FindingClass(StrEnum):
    """Coverage gaps are ``policy``; model net-new findings are ``sast`` with source ``llm``."""

    SECRET = "secret"
    SCA = "sca"
    SAST = "sast"
    POLICY = "policy"


class Novelty(StrEnum):
    NEW = "new"
    PRE_EXISTING = "pre_existing"


class Resolution(StrEnum):
    BLOCKING = "blocking"
    NEEDS_PERSON = "needs_person"
    ADVISORY = "advisory"
    OK = "ok"


class ResolutionReason(StrEnum):
    OPEN = "open"
    SUPPRESSED_PATH = "suppressed_path"
    DISMISSED = "dismissed"
    WAIVED = "waived"
    APPROVED = "approved"


class Finding(VersionedContract):
    """One finding from a scanner, a manifest check, the coverage ledger or the model."""

    fingerprint: NonEmptyStr = Field(
        description="Hash of tool + rule_id + file + normalised snippet hash."
    )
    finding_id: NonEmptyStr = Field(description="Fingerprint plus occurrence index.")
    source: FindingSource
    finding_class: FindingClass = Field(
        validation_alias=AliasChoices("class", "finding_class"),
        serialization_alias="class",
    )
    tool: NonEmptyStr
    rule_id: NonEmptyStr
    cwe: str | None = Field(default=None, pattern=r"^CWE-\d+$")
    severity: Severity = Field(description="Normalised, from the severity map.")
    tool_severity: str | None = Field(default=None, description="The tool's own rating, kept.")
    file: NonEmptyStr
    lines: LineRange
    enclosing_function: str | None = None
    novelty: Novelty
    resolution: Resolution | None = Field(
        default=None, description="Set by the gate; absent before the gate has run."
    )
    resolution_reason: ResolutionReason | None = None
    sarif_ref: str | None = Field(
        default=None, description="Reference to the stored raw SARIF result."
    )


class RunAttempt(Contract):
    """Identifies one run attempt: ``pr:{repo}:{pr}:{head_sha}:{attempt}``."""

    repo: NonEmptyStr
    pr_number: int = Field(ge=1)
    head_sha: NonEmptyStr
    attempt: int = Field(ge=1)


class RunRecord(VersionedContract):
    """The result of one run attempt."""

    run_id: NonEmptyStr
    run: RunAttempt
    gate_mode: GateMode
    would_conclude: Conclusion = Field(description="The conclusion the gate table computes.")
    published_conclusion: Conclusion = Field(
        description="Differs from would_conclude only in shadow mode."
    )
    findings: list[Finding] = Field(default_factory=list[Finding])
    decisions: list[DecisionRecord] = Field(default_factory=list[DecisionRecord])
    files_not_analysed: list[str] = Field(default_factory=list[str])
