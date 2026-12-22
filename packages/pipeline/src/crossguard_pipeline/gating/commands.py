"""Which approval and waiver comments count, and why the others do not.

A ``ReviewCommand`` is a comment as written. It changes a resolution only when
every rule here lets it; a command that does not count changes nothing and is
recorded with one closed reason.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType

from crossguard_contracts import (
    Finding,
    FindingClass,
    Resolution,
    ReviewCommand,
    ReviewCommandKind,
)


class IgnoredReason(StrEnum):
    """Why a command does not count. The list is closed."""

    NOT_AN_APPROVER = "not_an_approver"
    UNKNOWN_FINDING = "unknown_finding"
    WRONG_RESOLUTION = "wrong_resolution"
    SECRET_NOT_WAIVABLE = "secret_not_waivable"
    SUPERSEDED = "superseded"


@dataclass(frozen=True)
class IgnoredCommand:
    """A command that changed nothing."""

    command: ReviewCommand
    reason: IgnoredReason
    finding_held: bool
    """Whether the run has a finding with the id the comment typed."""


@dataclass(frozen=True)
class CommandResolution:
    """The one command that counts for each finding id, and every other command."""

    accepted: Mapping[str, ReviewCommand]
    ignored: tuple[IgnoredCommand, ...]


_RESOLVES: Mapping[ReviewCommandKind, Resolution] = MappingProxyType(
    {
        ReviewCommandKind.APPROVE: Resolution.NEEDS_PERSON,
        ReviewCommandKind.WAIVE: Resolution.BLOCKING,
    }
)
"""The table resolution each kind of command may turn into advisory."""


def may_resolve(kind: ReviewCommandKind, resolution: Resolution | None) -> bool:
    """Whether a command of this kind applies to a finding the table resolved so."""
    return resolution is not None and _RESOLVES.get(kind) is resolution


def resolve_commands(
    commands: Sequence[ReviewCommand],
    *,
    approvers: frozenset[int],
    findings: Sequence[Finding],
    resolutions: Mapping[str, Resolution],
) -> CommandResolution:
    """Sort the commands into those that count and those that do not.

    ``findings`` are all findings the gate holds, pre-existing ones included.
    ``resolutions`` are the table resolutions of the new ones, by finding id.

    Anchor: ``approvers`` is ``ctx.manifest.gate.waiver_approvers``, read from
    the default branch's manifest, and ``approver_id`` is the numeric id GitHub
    gave the comment's author. The pull request writes neither: its own
    ``security-arch.yaml`` is never the judging manifest, and a comment cannot
    choose its author's id. With no manifest the set is empty and no command
    counts.

    The reasons are decided in this order: the author is not an approver; no
    finding has the id; the command would waive a secret; the finding's table
    resolution is not the one the command's kind resolves (needs-person for
    ``approve``, blocking for ``waive``). A secret is told by the finding's
    class, not by its row, so no command ever counts for one.

    Of the commands that pass for one finding the first counts and the others
    are superseded.
    """
    held = {finding.finding_id for finding in findings}
    secret = {f.finding_id for f in findings if f.finding_class is FindingClass.SECRET}
    accepted: dict[str, ReviewCommand] = {}
    ignored: list[IgnoredCommand] = []
    for command in commands:
        finding_id = command.finding_id
        reason: IgnoredReason | None = None
        if command.approver_id not in approvers:
            reason = IgnoredReason.NOT_AN_APPROVER
        elif finding_id not in held:
            reason = IgnoredReason.UNKNOWN_FINDING
        elif finding_id in secret and command.kind is ReviewCommandKind.WAIVE:
            reason = IgnoredReason.SECRET_NOT_WAIVABLE
        elif finding_id in secret or not may_resolve(command.kind, resolutions.get(finding_id)):
            reason = IgnoredReason.WRONG_RESOLUTION
        elif finding_id in accepted:
            reason = IgnoredReason.SUPERSEDED
        if reason is None:
            accepted[finding_id] = command
        else:
            ignored.append(IgnoredCommand(command, reason, finding_held=finding_id in held))
    return CommandResolution(accepted=MappingProxyType(accepted), ignored=tuple(ignored))
