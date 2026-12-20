"""ReviewCommand: an approval or waiver given in a pull-request comment (spec 5.2 step 8)."""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field

from ._base import Contract, FindingId, NonEmptyStr, VersionedContract

REASON_MAX_CHARS = 1000


class ReviewCommandKind(StrEnum):
    """``approve`` resolves a needs-person finding; ``waive`` waives a blocking one."""

    APPROVE = "approve"
    WAIVE = "waive"


class ReviewCommand(VersionedContract):
    """``/crossguard approve|waive <finding_id> <reason>``, already parsed.

    This is the comment as written, not a decision. The gate accepts it only
    when ``approver_id`` is in the manifest's ``gate.waiver_approvers`` and the
    finding is one the command may resolve; a secret finding is never waived.
    ``reason`` is text typed by a person: store and show it escaped, and never
    pass it to an agent.
    """

    kind: ReviewCommandKind
    finding_id: FindingId
    approver_id: int = Field(ge=1, description="Numeric GitHub user id of the commenter.")
    reason: NonEmptyStr = Field(max_length=REASON_MAX_CHARS)
    comment_id: int = Field(ge=1, description="GitHub id of the issue comment.")


class Waiver(Contract):
    """The accepted command behind a waived or approved resolution."""

    kind: ReviewCommandKind
    approver_id: int = Field(ge=1)
    reason: NonEmptyStr = Field(max_length=REASON_MAX_CHARS)
    comment_id: int = Field(ge=1)
