"""Finding (spec 5.1)."""

from __future__ import annotations

from enum import StrEnum
from typing import Self

from pydantic import AliasChoices, Field, model_validator

from ._base import Contract, CweId, FindingId, LineRange, NonEmptyStr, Severity, VersionedContract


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


class FindingKind(StrEnum):
    """What the finding is, so the gate can pick its table row without reading text.

    ``scanner_finding`` and ``llm_net_new`` are told apart further by ``class``,
    ``severity`` and ``sca``. Every other kind is a ``policy`` finding and maps
    to one row of the gate table (spec 5.2 step 8).
    """

    SCANNER_FINDING = "scanner_finding"
    """A result reported by Gitleaks, Semgrep, Bandit or OSV-Scanner."""
    LLM_NET_NEW = "llm_net_new"
    """A finding only the model reported; code assigned its id and severity."""
    ROUTE_AUTH_VIOLATION = "route_auth_violation"
    """A route with no matching rule, without the required dependency, or unresolvable."""
    SUPPRESSION_ADDED = "suppression_added"
    """The pull request adds an inline suppression or an ignore entry."""
    MANIFEST_MISSING = "manifest_missing"
    """The default branch has no manifest."""
    MANIFEST_INVALID = "manifest_invalid"
    """The default branch's manifest does not validate."""
    MANIFEST_LOOSENED = "manifest_loosened"
    """The pull request changes the manifest in any way that is not only tightening."""
    MANIFEST_TIGHTENED = "manifest_tightened"
    """The pull request only tightens the manifest; listed with its proof."""
    TRUST_ANCHOR_CHANGED = "trust_anchor_changed"
    """The definition of a trust anchor changed; always treated as loosening."""
    PROTECTED_FILE_CHANGED = "protected_file_changed"
    """A protected file other than the manifest changed; always treated as loosening."""
    FILE_NOT_ANALYSED = "file_not_analysed"
    """A changed Python file that an applicable tool skipped (size, parse error, syntax)."""
    TOOL_ERROR = "tool_error"
    """A scanner failed."""
    TOOL_TIMEOUT = "tool_timeout"
    """A scanner ran out of time."""
    UNSCANNABLE_CONTENT = "unscannable_content"
    """A new submodule, a new symlink or a notebook."""
    ANALYSIS_NOT_OBTAINED = "analysis_not_obtained"
    """Model analysis was called for by a trigger and no verdict was obtained."""


LOCATED_KINDS = frozenset({FindingKind.SCANNER_FINDING, FindingKind.LLM_NET_NEW})
"""Kinds that must name a file."""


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


class ScaAdvisory(Contract):
    """The dependency advisory behind an ``sca`` finding.

    The gate blocks on a critical or high advisory only when a fix is available,
    so ``fix_available`` is a fact the scanner adapter must state.
    """

    package: NonEmptyStr
    advisory_id: NonEmptyStr = Field(description="For example a GHSA, CVE or OSV id.")
    fix_available: bool


class Finding(VersionedContract):
    """One finding from a scanner, a manifest check, the coverage ledger or the model.

    ``severity`` comes from the severity map (CWE and class) and from nothing
    else: no verdict, including a verdict's ``cwe``, ever changes it.
    """

    fingerprint: NonEmptyStr = Field(
        description="Hash of tool + rule_id + file + normalised snippet hash."
    )
    finding_id: FindingId = Field(description="Fingerprint plus occurrence index.")
    source: FindingSource
    finding_class: FindingClass = Field(
        validation_alias=AliasChoices("class", "finding_class"),
        serialization_alias="class",
    )
    kind: FindingKind
    tool: NonEmptyStr
    rule_id: NonEmptyStr
    cwe: CweId | None = None
    severity: Severity = Field(description="Normalised, from the severity map.")
    tool_severity: str | None = Field(default=None, description="The tool's own rating, kept.")
    file: NonEmptyStr | None = Field(
        default=None,
        description="Repository-relative path. Required for scanner and model findings.",
    )
    lines: LineRange | None = Field(
        default=None,
        description=(
            "Required for scanner and model findings, except an sca finding, "
            "which may name only the dependency file."
        ),
    )
    enclosing_function: str | None = None
    sca: ScaAdvisory | None = Field(default=None, description="Set exactly when the class is sca.")
    manifest_rule: NonEmptyStr | None = Field(
        default=None,
        description="Id of the manifest route rule or architecture rule the finding rests on.",
    )
    novelty: Novelty
    resolution: Resolution | None = Field(
        default=None, description="Set by the gate; absent before the gate has run."
    )
    resolution_reason: ResolutionReason | None = Field(
        default=None, description="Set together with resolution, never alone."
    )
    sarif_ref: str | None = Field(
        default=None, description="Reference to the stored raw SARIF result."
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        kind, cls = self.kind, self.finding_class
        if kind is FindingKind.SCANNER_FINDING:
            if self.source is not FindingSource.SCANNER:
                raise ValueError("a scanner_finding has source scanner")
            if cls is FindingClass.POLICY:
                raise ValueError("a scanner_finding has class secret, sca or sast")
        elif kind is FindingKind.LLM_NET_NEW:
            if self.source is not FindingSource.LLM or cls is not FindingClass.SAST:
                raise ValueError("an llm_net_new finding has source llm and class sast")
        elif cls is not FindingClass.POLICY:
            raise ValueError(f"a {kind.value} finding has class policy")
        if (self.source is FindingSource.LLM) != (kind is FindingKind.LLM_NET_NEW):
            raise ValueError("source llm and kind llm_net_new go together")

        if kind in LOCATED_KINDS:
            if self.file is None:
                raise ValueError(f"a {kind.value} finding must name a file")
            if self.lines is None and cls is not FindingClass.SCA:
                raise ValueError(f"a {kind.value} finding must name its lines")
        if self.lines is not None and self.file is None:
            raise ValueError("lines without a file")

        if (self.sca is not None) != (cls is FindingClass.SCA):
            raise ValueError("sca is set exactly when the class is sca")
        if (self.resolution is None) != (self.resolution_reason is None):
            raise ValueError("resolution and resolution_reason are set together or not at all")
        return self
