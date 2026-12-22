"""The resolution table of spec 5.2 step 8: one row for each new finding.

A row's id is the ``rule_id`` of the decision record and is stored in audit
events, so an id is never reused or renamed. A combination of kind, class and
source that the table does not name is ``gate.unknown``, which is blocking.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Check,
    Finding,
    FindingClass,
    FindingKind,
    FindingVerdict,
    Manifest,
    Resolution,
    ResolutionReason,
)

from ..types import CorroboratedNetNew, CorroboratedVerdict


class Row(StrEnum):
    """The rows of the table, by the id a decision record carries."""

    MANIFEST_MISSING = "gate.manifest-missing"
    MANIFEST_INVALID = "gate.manifest-invalid"
    UNKNOWN = "gate.unknown"
    """The table names no row for this kind, class and source."""
    ERROR = "gate.error"
    """Resolving the finding, or building its record, raised."""


@dataclass(frozen=True)
class RowRule:
    """What a row decides. ``would_change_if`` completes "this decision would change if ..."

    The sentence is written here and holds no data of the run.
    """

    resolution: Resolution
    reason: ResolutionReason
    would_change_if: str


def _blocking(would_change_if: str) -> RowRule:
    return RowRule(Resolution.BLOCKING, ResolutionReason.OPEN, would_change_if)


ROWS: Mapping[Row, RowRule] = MappingProxyType(
    {
        Row.MANIFEST_MISSING: _blocking(
            "the default branch held a security-arch.yaml that validates"
        ),
        Row.MANIFEST_INVALID: _blocking("the default branch's security-arch.yaml validated"),
        Row.UNKNOWN: _blocking(
            "the gate table gained a row for this kind, class and source, or an approver waived it"
        ),
        Row.ERROR: _blocking(
            "the gate resolved it without an internal error, or an approver waived it"
        ),
    }
)
"""Every row's resolution, reason and ``would_change_if``."""


@dataclass(frozen=True)
class RowOutcome:
    """The row a finding falls in, and the checks that put it there."""

    row: Row
    checks: tuple[Check, ...] = ()
    verdict: FindingVerdict | None = None
    """The verdict the row was decided on, if any."""


@dataclass(frozen=True)
class GateInputs:
    """What the table may read next to a finding.

    ``manifest`` is the default branch's, which the pull request cannot write.
    ``verdicts`` and ``net_new`` are keyed by finding id.
    """

    manifest: Manifest | None
    eligible: bool
    not_obtained_reason: AnalysisNotObtainedReason | None
    suppressed: frozenset[str]
    verdicts: Mapping[str, tuple[CorroboratedVerdict, ...]]
    net_new: Mapping[str, tuple[CorroboratedNetNew, ...]]
    approval_path_touched: bool


def resolve_row(finding: Finding, inputs: GateInputs) -> RowOutcome:
    """The one row of a new finding.

    Anchor: ``finding_class`` and ``kind`` are written by the scan and
    manifest-check code, never taken from the pull request's text. Only the two
    manifest-status kinds have a row so far; everything else is ``gate.unknown``.
    """
    del inputs
    if finding.finding_class is not FindingClass.POLICY:
        return RowOutcome(Row.UNKNOWN)
    match finding.kind:
        case FindingKind.MANIFEST_MISSING:
            return RowOutcome(Row.MANIFEST_MISSING)
        case FindingKind.MANIFEST_INVALID:
            return RowOutcome(Row.MANIFEST_INVALID)
        case _:
            return RowOutcome(Row.UNKNOWN)
