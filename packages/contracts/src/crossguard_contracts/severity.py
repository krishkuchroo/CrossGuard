"""Severity map (spec 5.1): normalised severity by CWE and finding class.

The map is part of the contracts, not of any target repository. Entries beyond
the classes the spec names are left to the builder (spec 10).
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field

from ._base import Contract, NonEmptyStr, Severity, VersionedContract
from .finding import FindingClass


class CweCategory(StrEnum):
    INJECTION = "injection"
    DESERIALISATION = "deserialisation"
    COMMAND_OR_CODE_EXECUTION = "command_or_code_execution"
    PATH_TRAVERSAL = "path_traversal"
    SSRF = "ssrf"
    MISSING_AUTH = "missing_auth"
    OTHER = "other"


class SeverityRule(Contract):
    cwe: str = Field(pattern=r"^CWE-\d+$")
    category: CweCategory
    finding_class: FindingClass
    severity_on_production: Severity = Field(
        description=(
            "Applies when the file is on a production surface or imported by a production module."
        )
    )
    severity_elsewhere: Severity | None = Field(
        default=None,
        description="Applies otherwise; null means the tool's rating, normalised.",
    )


class ToolRatedRule(Contract):
    """One rule of one scanner."""

    tool: NonEmptyStr
    rule_id: NonEmptyStr


class SeverityMap(VersionedContract):
    revision: NonEmptyStr = Field(description="Reported with every metric as the rule revision.")
    rules: list[SeverityRule]
    tool_rated: list[ToolRatedRule] = Field(
        default_factory=list[ToolRatedRule],
        description=(
            "Scanner rules whose findings keep the tool's rating, whatever their CWE says: "
            "they report something that does no harm by itself."
        ),
    )
    tool_rating_fallback: dict[str, Severity] = Field(
        default_factory=dict[str, Severity],
        description="Lower-cased tool rating to normalised severity, for CWEs with no rule.",
    )


def _sast_high(cwe: str, category: CweCategory) -> SeverityRule:
    return SeverityRule(
        cwe=cwe,
        category=category,
        finding_class=FindingClass.SAST,
        severity_on_production=Severity.HIGH,
    )


DEFAULT_SEVERITY_MAP = SeverityMap(
    revision="2026-12-29.2",
    rules=[
        _sast_high("CWE-74", CweCategory.INJECTION),
        _sast_high("CWE-79", CweCategory.INJECTION),
        _sast_high("CWE-89", CweCategory.INJECTION),
        _sast_high("CWE-90", CweCategory.INJECTION),
        _sast_high("CWE-643", CweCategory.INJECTION),
        _sast_high("CWE-1336", CweCategory.INJECTION),
        _sast_high("CWE-502", CweCategory.DESERIALISATION),
        _sast_high("CWE-77", CweCategory.COMMAND_OR_CODE_EXECUTION),
        _sast_high("CWE-78", CweCategory.COMMAND_OR_CODE_EXECUTION),
        _sast_high("CWE-94", CweCategory.COMMAND_OR_CODE_EXECUTION),
        _sast_high("CWE-95", CweCategory.COMMAND_OR_CODE_EXECUTION),
        _sast_high("CWE-22", CweCategory.PATH_TRAVERSAL),
        _sast_high("CWE-918", CweCategory.SSRF),
        _sast_high("CWE-306", CweCategory.MISSING_AUTH),
        _sast_high("CWE-862", CweCategory.MISSING_AUTH),
        # A TLS connection that does not check the certificate. Bandit rates two spellings of it
        # differently (B501 high, B323 medium).
        _sast_high("CWE-295", CweCategory.OTHER),
    ],
    # Bandit's findings for a line that only imports pickle or subprocess. An import runs nothing,
    # and what is done with the module has rules of its own, also when a function of it is only
    # handed on (the package's own Semgrep rules). A few uses are reported by none: README.
    tool_rated=[
        ToolRatedRule(tool="bandit", rule_id="B403"),
        ToolRatedRule(tool="bandit", rule_id="B404"),
    ],
    tool_rating_fallback={
        "critical": Severity.CRITICAL,
        "error": Severity.HIGH,
        "high": Severity.HIGH,
        "warning": Severity.MEDIUM,
        "medium": Severity.MEDIUM,
        "note": Severity.LOW,
        "info": Severity.LOW,
        "low": Severity.LOW,
    },
)
"""Starting entries only: the classes spec 5.1 names. Lane V extends it through a contract PR."""
