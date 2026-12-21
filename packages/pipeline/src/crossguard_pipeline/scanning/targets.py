"""Which changed files each scanner is given, on each side."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from ..types import ChangedFile, ReviewContext
from .fs import PathKind, classify_path, validate_repo_path
from .model import Scanner, Side, Target


@dataclass(frozen=True)
class ChangedEntry:
    """A changed file with what this stage established about it.

    ``valid`` is False when ``path`` (or ``previous_path`` of a rename) is not a
    normalised repository-relative path. ``head_kind`` is None for a removed
    file and when there is no head checkout.
    """

    change: ChangedFile
    valid: bool
    head_kind: PathKind | None


def classify_changed(ctx: ReviewContext) -> tuple[ChangedEntry, ...]:
    entries: list[ChangedEntry] = []
    for change in ctx.changed_files:
        valid = validate_repo_path(change.path)
        if change.status == "renamed" and change.previous_path is not None:
            valid = valid and validate_repo_path(change.previous_path)
        head_kind: PathKind | None = None
        if valid and change.status != "removed" and ctx.head_dir is not None:
            head_kind = classify_path(ctx.head_dir, change.path)
        entries.append(ChangedEntry(change=change, valid=valid, head_kind=head_kind))
    return tuple(entries)


def _gitleaks_targets(entries: Sequence[ChangedEntry], side: Side) -> list[Target]:
    targets: list[Target] = []
    for entry in entries:
        change = entry.change
        if not entry.valid or change.status == "removed":
            continue
        if entry.head_kind is not PathKind.REGULAR:
            continue
        if side is Side.HEAD:
            targets.append(Target(change.path, change.path))
        elif change.status in ("modified", "renamed"):
            targets.append(Target(change.path, change.previous_path or change.path))
    return targets


def targets_for(
    scanner: Scanner,
    entries: Sequence[ChangedEntry],
    *,
    side: Side,
    max_file_bytes: int,
) -> tuple[Target, ...]:
    """The targets ``scanner`` gets on ``side``, sorted by path.

    ``max_file_bytes`` applies to the Python scanners (later plans); Gitleaks
    targets are not capped.
    """
    del max_file_bytes
    found: list[Target] = []
    if scanner is Scanner.GITLEAKS:
        found = _gitleaks_targets(entries, side)
    return tuple(sorted(found, key=lambda t: t.path))
