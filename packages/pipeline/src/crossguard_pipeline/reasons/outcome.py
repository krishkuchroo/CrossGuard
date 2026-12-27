"""What a reason check answers (D-05): confirmed, or not confirmed with one word.

The words are a closed list written by this package. None of them is text of a
model or of a checkout, and none is the gate's own ``absent`` or ``failed``.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Final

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
    """The checker raised, so it gave no answer."""
    ANCHOR_CHANGED = "anchor-changed"
    """The sanitizer is a trust anchor whose module differs from the reference tree's."""
    NO_TREE = "no-tree"
    """A tree the checker reads was not there or could not be loaded."""
    SANITIZER_KIND_NOT_STATED = "sanitizer-kind-not-stated"
    """The sanitizer is unchanged, and the manifest does not say that it is for
    this family of sink."""


NEVER_RAN: Final = frozenset(
    {
        ReasonDetail.CHECK_ERROR,
        ReasonDetail.NO_TREE,
        ReasonDetail.FILE_NOT_PARSED,
        ReasonDetail.NOT_PYTHON,
    }
)
"""The words of a check that did not look at the code: it raised, or what it reads
was not there or is nothing it can read. The gate takes one for a missing check when
it decides whether a person is asked. Every other word is an answer: the checker
looked and did not confirm, or (``rule-not-in-table``) code holds no check for the
rule, as it holds none for the reason ``other``."""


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
