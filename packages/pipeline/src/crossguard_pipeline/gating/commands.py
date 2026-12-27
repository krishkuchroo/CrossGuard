"""Which approval and waiver comments count, and why the others do not.

A ``ReviewCommand`` is a comment as written. It changes a resolution only when
every rule here lets it; a command that does not count changes nothing and is
recorded with one closed reason.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Mapping, Sequence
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

MAX_IGNORED_COMMAND_EVENTS = 50
"""How many commands that did not count get an event of their own in one run.

Anyone can comment on a public pull request, so the number of commands is not
bounded by anything the repository controls. Past this many, one event says how
many were left out.
"""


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


def may_resolve(
    kind: ReviewCommandKind, resolution: Resolution | None, *, would_block: bool = False
) -> bool:
    """Whether a command of this kind applies to a finding the table resolved so.

    ``would_block`` marks a finding that needs a person only because of what a
    model answered (``Row.SAST_HIGH_CALLED_FALSE``). A ``waive`` counts for it as
    well: who accepted it while it blocked accepted more than this. It does not
    work the other way round: an ``approve`` never counts for a finding that blocks.
    """
    if resolution is None:
        return False
    either = would_block and resolution is Resolution.NEEDS_PERSON
    return either or _RESOLVES.get(kind) is resolution


def resolve_commands(
    commands: Sequence[ReviewCommand],
    *,
    approvers: frozenset[int],
    findings: Sequence[Finding],
    resolutions: Mapping[str, Resolution],
    would_block: Collection[str] = (),
) -> CommandResolution:
    """Sort the commands into those that count and those that do not.

    ``findings`` are all findings the gate holds, pre-existing ones included.
    ``resolutions`` are the table resolutions of the new ones, by finding id, and
    ``would_block`` the ids for which ``may_resolve`` lets a ``waive`` count too.

    Anchor: ``approvers`` is ``ctx.manifest.gate.waiver_approvers``, read from
    the default branch's manifest, and ``approver_id`` is the numeric id GitHub
    gave the comment's author. The pull request writes neither: its own
    ``security-arch.yaml`` is never the judging manifest, and a comment cannot
    choose its author's id. With no manifest the set is empty and no command
    counts.

    For each command, in input order, the first of these that applies is its
    reason:

    1. ``not_an_approver``: the author's id is not in ``approvers``.
    2. ``unknown_finding``: no finding has the id.
    3. ``secret_not_waivable``: the command is a ``waive`` and a finding with
       the id is of class secret. This is told by the class and not by the
       row, so a secret whose row is ``gate.error`` is refused too.
    4. ``wrong_resolution``: more than one finding has the id; or the finding
       has no table resolution (it is pre-existing); or its resolution is not
       one the command's kind resolves, needs-person for ``approve`` and
       blocking for ``waive`` (and see ``would_block``). An ``approve`` on a
       secret ends here as well, so no command ever counts for a secret.

    Of the commands that pass for one finding the one with the lowest
    ``comment_id`` counts (the first given when two are equal) and the others
    are ``superseded``. A command that did not pass never supersedes one that
    did.

    Matching is by finding id alone. The command carries no head commit, so
    this function cannot tell which commit the comment was written about. What
    an id stands for, and so when an approval stops counting, is the job of
    ``scanning.binding``.
    """
    holders = Counter(finding.finding_id for finding in findings)
    secret = {f.finding_id for f in findings if f.finding_class is FindingClass.SECRET}
    passed: dict[str, list[ReviewCommand]] = {}
    reasons: list[IgnoredReason | None] = []
    for command in commands:
        finding_id = command.finding_id
        reason: IgnoredReason | None = None
        if command.approver_id not in approvers:
            reason = IgnoredReason.NOT_AN_APPROVER
        elif finding_id not in holders:
            reason = IgnoredReason.UNKNOWN_FINDING
        elif finding_id in secret and command.kind is ReviewCommandKind.WAIVE:
            reason = IgnoredReason.SECRET_NOT_WAIVABLE
        elif (
            finding_id in secret
            or holders[finding_id] != 1
            or not may_resolve(
                command.kind,
                resolutions.get(finding_id),
                would_block=finding_id in would_block,
            )
        ):
            reason = IgnoredReason.WRONG_RESOLUTION
        else:
            passed.setdefault(finding_id, []).append(command)
        reasons.append(reason)
    accepted = {
        finding_id: min(group, key=lambda command: command.comment_id)
        for finding_id, group in passed.items()
    }
    ignored: list[IgnoredCommand] = []
    for command, reason in zip(commands, reasons, strict=True):
        if reason is None:
            if accepted[command.finding_id] is command:
                continue
            reason = IgnoredReason.SUPERSEDED
        ignored.append(IgnoredCommand(command, reason, finding_held=command.finding_id in holders))
    return CommandResolution(accepted=MappingProxyType(accepted), ignored=tuple(ignored))
