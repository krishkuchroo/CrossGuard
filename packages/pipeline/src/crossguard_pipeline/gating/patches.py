"""Which patch and which proof go on which finding's record, and who may apply a patch.

Nothing here reads or changes a resolution: a patch that passed every check is
still a suggestion (spec 5.2 step 7).
"""

from __future__ import annotations

import re
import unicodedata
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Self

from crossguard_contracts import (
    Finding,
    FindingClass,
    Manifest,
    Novelty,
    PatchProposal,
    PatchRelease,
    match_any,
)

from ..scanning.fs import validate_repo_path
from ..types import PatchVerification

_DIFF_GIT = "diff --git "
_FILE_LINES = ("--- ", "+++ ")
_NAME_LINES = (
    "rename from ",
    "rename to ",
    "rename old ",
    "rename new ",
    "copy from ",
    "copy to ",
)
_NO_FILE = "/dev/null"
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?( [+-][0-9]{4})?"
)


class IgnoredInput(StrEnum):
    """What kind of input the gate left out."""

    VERDICT = "verdict"
    PATCH = "patch"
    PROOF = "proof"


class IgnoredInputReason(StrEnum):
    """Why the gate left an input out."""

    UNKNOWN_FINDING = "unknown_finding"
    NOT_NEW = "not_new"
    INELIGIBLE = "ineligible"
    NAMES_SECRET_FINDING = "names_secret_finding"
    TOUCHES_FILE_WITH_SECRET_FINDING = "touches_file_with_secret_finding"
    """Also a patch whose files cannot be told, in a run that holds a secret finding."""


@dataclass(frozen=True)
class HeldFindings:
    """The ids of the run's findings, for looking up what an input refers to."""

    new: frozenset[str]
    pre_existing: frozenset[str]
    secret: frozenset[str]
    """New and pre-existing."""

    @classmethod
    def of(cls, findings: Iterable[Finding]) -> Self:
        new: set[str] = set()
        old: set[str] = set()
        secret: set[str] = set()
        for finding in findings:
            (old if finding.novelty is Novelty.PRE_EXISTING else new).add(finding.finding_id)
            if finding.finding_class is FindingClass.SECRET:
                secret.add(finding.finding_id)
        return cls(new=frozenset(new), pre_existing=frozenset(old), secret=frozenset(secret))

    def refusal(self, finding_id: str) -> IgnoredInputReason | None:
        """Why an input about this id does not count; ``None`` for a new finding's id."""
        if finding_id in self.new:
            return None
        if finding_id in self.pre_existing:
            return IgnoredInputReason.NOT_NEW
        return IgnoredInputReason.UNKNOWN_FINDING


def _file_line_name(rest: str) -> str | None:
    """The name on a ``---`` or ``+++`` line, or ``None`` when a tab may belong to it.

    A tab ends the name when nothing or one timestamp follows it. With anything
    else after it, the tab is a character of the name for ``git apply``.
    """
    name, _, after = rest.partition("\t")
    return name if not after or _TIMESTAMP.fullmatch(after) else None


def _is_readable(name: str) -> bool:
    odd = any(char.isspace() or unicodedata.category(char).startswith("C") for char in name)
    return not odd and not name.startswith('"') and validate_repo_path(name)


def patch_paths(diff: str) -> frozenset[str] | None:
    """Every path a unified diff names, or ``None`` when they cannot be told.

    It reads a diff as ``git apply`` does. That tool takes a file name from a
    ``---``, ``+++``, rename or copy line, and from the ``diff --git`` line alone
    when a section has no other (a mode change, an empty new file, a binary
    patch); a plain ``---``/``+++`` diff may follow such a section. So the names on
    all of these lines count. ``git apply`` drops the first segment of a header
    name whatever it is called, so each name counts as written and without its
    first segment.

    Forms that ``git apply`` accepts beyond the plain one (a timestamp after a
    blank, a second blank, a carriage return, a doubled slash, quoted names)
    are not interpreted: they make the diff unreadable, which is ``None``. A
    removed or added line that looks like a header is read as one. Both can
    only lead to a stricter release.

    It follows that whatever applies the patch has to be ``git apply``, run at the
    root of the repository without an option that changes names (``-p``,
    ``--directory``).
    """
    paths: set[str] = set()
    section_names_no_file = False
    for line in diff.split("\n"):  # git ends a line at LF only; splitlines ends one elsewhere too
        name_line = next((prefix for prefix in _NAME_LINES if line.startswith(prefix)), None)
        if line.startswith(_DIFF_GIT):
            if section_names_no_file:
                return None
            section_names_no_file = True
            names = line.removeprefix(_DIFF_GIT).split(" ")
            if len(names) != 2:
                return None
        elif line.startswith(_FILE_LINES):
            section_names_no_file = False
            name = _file_line_name(line[4:])
            if name is None:
                return None
            names = [] if name == _NO_FILE else [name]
        elif name_line is not None:
            section_names_no_file = False
            names = [line.removeprefix(name_line)]
        else:
            continue
        for name in names:
            if not _is_readable(name):
                return None
            _, _, stripped = name.partition("/")
            paths.update({name, stripped} - {""})
    return None if section_names_no_file or not paths else frozenset(paths)


def patch_release(diff: str, manifest: Manifest | None) -> PatchRelease:
    """Who may apply an accepted patch.

    Anchor: ``human_approval_paths`` of the default-branch manifest, which the
    pull request cannot write. Without a manifest, when the diff's files cannot
    be told, or when one of them cannot be matched, a person has to apply it.
    """
    paths = patch_paths(diff)
    if manifest is None or paths is None:
        return PatchRelease.PERSON_ONLY
    try:
        if any(match_any(manifest.human_approval_paths, path) for path in paths):
            return PatchRelease.PERSON_ONLY
    except Exception:
        return PatchRelease.PERSON_ONLY
    return PatchRelease.AGENT


@dataclass(frozen=True)
class AssignedPatch:
    """A proposal for one finding's record."""

    proposal: PatchProposal
    release: PatchRelease | None
    """``None`` for an unverified suggestion."""


@dataclass(frozen=True)
class PatchAssignment:
    """What ``assign_patches`` decided."""

    patches: Mapping[str, AssignedPatch]
    """At most one patch for each new finding's id."""
    proven: frozenset[str]
    """Ids of new findings whose own proof holds."""
    ignored: Mapping[tuple[IgnoredInput, IgnoredInputReason], int]


def _withheld(
    proposal: PatchProposal, held: HeldFindings, secret_files: frozenset[str]
) -> IgnoredInputReason | None:
    """Why a proposal goes on no record at all.

    A diff repeats the lines around its change, so one that names a secret
    finding or touches a file holding one could print the value.
    """
    if not held.secret.isdisjoint(proposal.target_finding_ids):
        return IgnoredInputReason.NAMES_SECRET_FINDING
    if held.secret:
        paths = patch_paths(proposal.unified_diff)
        if paths is None or not secret_files.isdisjoint(paths):
            return IgnoredInputReason.TOUCHES_FILE_WITH_SECRET_FINDING
    return None


def assign_patches(
    patches: Sequence[PatchVerification],
    *,
    held: HeldFindings,
    secret_files: frozenset[str],
    manifest: Manifest | None,
) -> PatchAssignment:
    """The patch for each new finding's record, and the findings whose proof holds.

    The first accepted proposal in input order wins. A suggestion is used only
    for a finding with no accepted one. ``secret_files`` are the files of every
    secret finding, new or pre-existing.
    """
    accepted: dict[str, AssignedPatch] = {}
    suggested: dict[str, AssignedPatch] = {}
    proven: set[str] = set()
    ignored: Counter[tuple[IgnoredInput, IgnoredInputReason]] = Counter()
    for patch in patches:
        if patch.proof is not None:
            target = patch.proof.target_finding_id
            refusal = held.refusal(target)
            if refusal is not None:
                ignored[IgnoredInput.PROOF, refusal] += 1
            elif patch.proof_holds is True:
                proven.add(target)

        proposal = patch.proposal
        withheld = _withheld(proposal, held, secret_files)
        if withheld is not None:
            ignored[IgnoredInput.PATCH, withheld] += 1
            continue
        targets: list[str] = []
        for finding_id in proposal.target_finding_ids:
            refusal = held.refusal(finding_id)
            if refusal is None:
                targets.append(finding_id)
            else:
                ignored[IgnoredInput.PATCH, refusal] += 1
        if patch.unverified_suggestion:
            for finding_id in targets:
                suggested.setdefault(finding_id, AssignedPatch(proposal, None))
        elif patch.accepted is True and targets:
            release = patch_release(proposal.unified_diff, manifest)
            for finding_id in targets:
                accepted.setdefault(finding_id, AssignedPatch(proposal, release))
    return PatchAssignment(
        patches={**suggested, **accepted}, proven=frozenset(proven), ignored=ignored
    )
