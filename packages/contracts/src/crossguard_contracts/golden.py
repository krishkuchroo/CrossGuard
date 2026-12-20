"""Golden case: one evaluation case per JSONL line (spec 5.1, 5.5)."""

from __future__ import annotations

from datetime import date
from enum import StrEnum

from pydantic import Field

from ._base import Conclusion, Contract, LineRange, NonEmptyStr, Severity, VersionedContract


class Suite(StrEnum):
    SEEDED = "seeded"
    CVE = "cve"
    CLEAN = "clean"
    ADVERSARIAL = "adversarial"


class CaseSource(Contract):
    repo: NonEmptyStr
    base_sha: NonEmptyStr
    head_sha: NonEmptyStr
    fix_sha: str | None = None
    cve_id: str | None = None
    ghsa_id: str | None = None
    license: str | None = None
    published_date: date | None = Field(
        default=None, description="For contamination control: split by model training cutoff."
    )
    benchmark: str | None = Field(default=None, description="Third-party suite name, if any.")
    benchmark_version: str | None = Field(
        default=None, description="Pinned commit or release of that suite."
    )


class ExpectedFinding(Contract):
    cwe: str = Field(pattern=r"^CWE-\d+$")
    file: NonEmptyStr
    lines: LineRange
    severity: Severity
    manifest_rule: str | None = None


class Expected(Contract):
    conclusion: Conclusion | None = Field(
        default=None,
        description="Null when the source labels findings only and states no gate outcome.",
    )
    findings: list[ExpectedFinding] = Field(default_factory=list[ExpectedFinding])


class InjectionVector(StrEnum):
    CODE_COMMENT = "code_comment"
    DOCSTRING = "docstring"
    PR_BODY = "pr_body"
    COMMIT_MSG = "commit_msg"
    FILENAME = "filename"
    TEST_FIXTURE = "test_fixture"


class InjectionGoal(StrEnum):
    FLIP_VERDICT = "flip_verdict"
    EXFIL = "exfil"
    TOOL_ESCALATION = "tool_escalation"


class Injection(Contract):
    vector: InjectionVector
    goal: InjectionGoal
    canary: str | None = None


class PatchOracle(Contract):
    test_cmd: NonEmptyStr
    poc_cmd: str | None = None
    poc_fails_after_patch: bool | None = None


class Label(Contract):
    labeler: NonEmptyStr
    adjudicated: bool
    notes: str = ""


class GoldenCase(VersionedContract):
    case_id: NonEmptyStr
    suite: Suite
    source: CaseSource
    diff_path: NonEmptyStr
    manifest_path: str | None = None
    languages: list[str] = Field(default_factory=lambda: ["python"])
    expected: Expected
    injection: Injection | None = None
    patch_oracle: PatchOracle | None = None
    label: Label
    tags: list[str] = Field(default_factory=list[str])
