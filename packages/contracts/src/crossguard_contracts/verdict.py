"""Verdict, PatchProposal and ProofTest: the model's outputs (spec 5.1).

Model output reaches control flow only through the enums here and through
grounding checks that can only discard a verdict. ``rationale`` reaches nothing.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Self

from pydantic import Field, model_validator

from ._base import Contract, LineRange, NonEmptyStr, Provider, Sha256Hex, VersionedContract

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


class Citation(Contract):
    """The citation fields shared by per-finding verdicts and net-new findings."""

    cwe: str | None = Field(default=None, pattern=r"^CWE-\d+$")
    cited_file: NonEmptyStr
    cited_lines: LineRange
    cited_symbol: NonEmptyStr
    evidence_quote: NonEmptyStr = Field(
        description="Must appear verbatim in the cited lines of the head commit."
    )
    rationale: str = Field(
        max_length=RATIONALE_MAX_CHARS,
        description="Shown to people as escaped plain text. Reaches no control flow.",
    )
    manifest_rule: str | None = Field(
        default=None, description="Id of a manifest rule the claim cites."
    )


class FindingVerdict(Citation):
    finding_id: NonEmptyStr
    disposition: Disposition
    reason_code: ReasonCode | None = Field(
        default=None, description="Required when the disposition is false_positive."
    )

    @model_validator(mode="after")
    def _false_positive_names_a_reason(self) -> Self:
        if self.disposition is Disposition.FALSE_POSITIVE and self.reason_code is None:
            raise ValueError("a false_positive verdict must carry a reason_code")
        return self


class NetNewFinding(Citation):
    """A finding only the model reported. Code assigns its id and severity."""


class Verdict(VersionedContract):
    """The strict output of one verifier call."""

    verdicts: list[FindingVerdict] = Field(default_factory=list[FindingVerdict])
    net_new_findings: list[NetNewFinding] = Field(default_factory=list[NetNewFinding])
    insufficient_context: bool = Field(
        default=False,
        description="True is treated as needs_human for every finding in the call.",
    )


class VerdictEnvelope(VersionedContract):
    """A verdict plus the fields code adds around it."""

    model_id: NonEmptyStr
    prompt_version: NonEmptyStr
    input_digest: Sha256Hex
    provider: Provider
    verdict: Verdict


class PatchProposal(VersionedContract):
    """Output of a separate verifier call, made only for confirmed true positives."""

    target_finding_ids: list[NonEmptyStr] = Field(min_length=1)
    unified_diff: NonEmptyStr


class ProofTest(VersionedContract):
    """One new test file for a net-new finding, requested without sight of any patch."""

    target_finding_id: NonEmptyStr
    test_file: NonEmptyStr
    test_source: NonEmptyStr
