"""Verdict, PatchProposal and ProofTest: the model's outputs (spec 5.1).

Model output reaches control flow only through the enums here and through
grounding checks that can only discard a verdict. ``rationale`` reaches nothing.

A verdict's ``cwe`` is the model's opinion of the weakness class. It never
changes ``Finding.severity``: the severity of a scanner finding is fixed by the
severity map from the scanner's own rule before any model call, and a net-new
finding's severity is assigned by code from the map.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Self

from pydantic import Field, field_validator, model_validator

from ._base import (
    Contract,
    CweId,
    FindingId,
    LineRange,
    NonEmptyStr,
    Provider,
    Sha256Hex,
    VersionedContract,
)

RATIONALE_MAX_CHARS = 280


class Disposition(StrEnum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    NEEDS_HUMAN = "needs_human"


class ReasonCode(StrEnum):
    """Closed list of dismissal reasons; each but ``other`` is a claim code can check."""

    CONSTANT_INPUT = "constant_input"
    PARAMETERIZED_QUERY = "parameterized_query"
    SAFE_API_VARIANT = "safe_api_variant"
    SANITIZED_BY_TRUSTED_FUNCTION = "sanitized_by_trusted_function"
    UNREACHABLE_BRANCH = "unreachable_branch"
    OTHER = "other"


_QUOTE = "Must appear verbatim in the cited lines of the head commit."
_RATIONALE = "Shown to people as escaped plain text. Reaches no control flow."
_RULE = "Id of a manifest rule the claim cites."


class FindingVerdict(Contract):
    """The model's verdict on one finding it was given.

    The citation fields are required for ``true_positive`` and
    ``false_positive``, which make a claim about the code. A ``needs_human``
    verdict makes none and may leave them out; a call that reports
    ``insufficient_context`` answers ``needs_human`` or gives no verdicts.
    """

    finding_id: FindingId
    disposition: Disposition
    reason_code: ReasonCode | None = Field(
        default=None, description="Required when the disposition is false_positive."
    )
    cwe: CweId | None = Field(default=None, description="Never changes Finding.severity.")
    cited_file: NonEmptyStr | None = None
    cited_lines: LineRange | None = None
    cited_symbol: NonEmptyStr | None = None
    evidence_quote: NonEmptyStr | None = Field(default=None, description=_QUOTE)
    rationale: str = Field(default="", max_length=RATIONALE_MAX_CHARS, description=_RATIONALE)
    manifest_rule: NonEmptyStr | None = Field(default=None, description=_RULE)

    @model_validator(mode="after")
    def _claims_are_cited(self) -> Self:
        if self.disposition is Disposition.NEEDS_HUMAN:
            return self
        if self.disposition is Disposition.FALSE_POSITIVE and self.reason_code is None:
            raise ValueError("a false_positive verdict must carry a reason_code")
        missing = [
            name
            for name in ("cited_file", "cited_lines", "cited_symbol", "evidence_quote")
            if getattr(self, name) is None
        ]
        if missing:
            raise ValueError(f"a {self.disposition.value} verdict must carry {', '.join(missing)}")
        return self


class NetNewFinding(Contract):
    """A finding only the model reported. Code assigns its id and severity."""

    cwe: CweId = Field(description="Code assigns the severity from the severity map by this.")
    cited_file: NonEmptyStr
    cited_lines: LineRange
    cited_symbol: NonEmptyStr
    evidence_quote: NonEmptyStr = Field(description=_QUOTE)
    rationale: str = Field(max_length=RATIONALE_MAX_CHARS, description=_RATIONALE)
    manifest_rule: NonEmptyStr | None = Field(default=None, description=_RULE)


class Verdict(VersionedContract):
    """The strict output of one verifier call."""

    verdicts: list[FindingVerdict] = Field(default_factory=list[FindingVerdict])
    net_new_findings: list[NetNewFinding] = Field(default_factory=list[NetNewFinding])
    insufficient_context: bool = Field(
        default=False,
        description="True is treated as needs_human for every finding in the call.",
    )

    @model_validator(mode="after")
    def _one_verdict_per_finding(self) -> Self:
        ids = [v.finding_id for v in self.verdicts]
        if len(ids) != len(set(ids)):
            raise ValueError("more than one verdict for the same finding_id")
        return self


class MaterialRef(Contract):
    """Lines of one file that were put in front of the model."""

    file: NonEmptyStr
    lines: list[LineRange] = Field(min_length=1)


class VerdictEnvelope(VersionedContract):
    """A verdict plus the fields code adds around it.

    ``given_finding_ids`` and ``given_material`` record what the call was shown,
    so grounding (C1) can be checked, and re-checked later, against the record
    rather than against a reconstruction of the prompt.
    """

    model_id: NonEmptyStr
    prompt_version: NonEmptyStr
    input_digest: Sha256Hex
    provider: Provider
    given_finding_ids: list[FindingId] = Field(
        description="The findings this call was asked about."
    )
    given_material: list[MaterialRef] = Field(
        description="The file lines this call was given, from the head commit."
    )
    verdict: Verdict


class PatchProposal(VersionedContract):
    """Output of a separate verifier call, made only for confirmed true positives."""

    target_finding_ids: list[FindingId] = Field(min_length=1)
    unified_diff: NonEmptyStr

    @field_validator("target_finding_ids")
    @classmethod
    def _targets_are_distinct(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError("target_finding_ids must not repeat")
        return value


class ProofTest(VersionedContract):
    """One new test file for a net-new finding, requested without sight of any patch."""

    target_finding_id: FindingId
    test_file: str = Field(
        pattern=r"^[A-Za-z0-9_][A-Za-z0-9_./-]*\.py$",
        max_length=255,
        description="Repository-relative path of a new .py file; no '..', '.', or empty segment.",
    )
    test_source: NonEmptyStr

    @field_validator("test_file")
    @classmethod
    def _stays_inside_the_repository(cls, value: str) -> str:
        if any(segment in ("", ".", "..") for segment in value.split("/")):
            raise ValueError("test_file must be a relative path with no '.', '..' or empty segment")
        return value
