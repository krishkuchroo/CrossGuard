"""What a reason check answers (D-05): confirmed, or not confirmed with one word.

The words are a closed list written by this package. None of them is text of a
model or of a checkout, and none is the gate's own ``absent`` or ``failed``.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from crossguard_contracts import Check, CorroborationCheck


class ReasonDetail(StrEnum):
    """Why a reason was not confirmed."""

    RULE_NOT_IN_TABLE = "rule-not-in-table"
    """The sink table has no row for the finding's tool, rule id and CWE category."""
    NOT_PYTHON = "not-python"
    FILE_NOT_PARSED = "file-not-parsed"
    """No source, or one that is not read here as the scanners and CPython read it."""
    SINK_NOT_FOUND = "sink-not-found"
    SINK_AMBIGUOUS = "sink-ambiguous"
    """More than one call on the finding's lines may be the one the rule reported."""
    REASON_NOT_FOR_THIS_SINK = "reason-not-for-this-sink"
    CANNOT_CONFIRM = "cannot-confirm"
    CHECK_ERROR = "check-error"
    """The checker raised, so it gave no answer. A dismissal it backs does not
    count, and the gate takes it for a check that is missing."""
    ANCHOR_CHANGED = "anchor-changed"
    """The sanitizer is a trust anchor whose module differs from the reference tree's."""
    NO_TREE = "no-tree"
    SANITIZER_KIND_NOT_STATED = "sanitizer-kind-not-stated"
    """The sanitizer is unchanged, and the manifest does not say that it is for
    this family of sink."""


@dataclass(frozen=True)
class ReasonOutcome:
    """The answer of one reason check. ``detail`` is None exactly when confirmed."""

    confirmed: bool
    detail: ReasonDetail | None

    def check(self) -> Check:
        """The ``c2`` line of a corroborated verdict; the detail is empty when confirmed."""
        detail = "" if self.confirmed or self.detail is None else self.detail.value
        return Check(
            name=CorroborationCheck.C2_REASON_CHECK.value, passed=self.confirmed, detail=detail
        )
