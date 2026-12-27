"""Which changed files each scanner is given, on each side."""

from __future__ import annotations

from collections.abc import Collection, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..analysis.pysource import is_python_file
from ..types import ChangedFile, ReviewContext
from .fs import PathKind, UnsafePathError, classify_path, read_prefix, validate_repo_path
from .model import Scanner, Side, Target
from .osv import is_osv_dependency_file


@dataclass(frozen=True)
class ChangedEntry:
    """A changed file with what this stage established about it.

    ``valid`` is False when ``path`` or ``previous_path`` is not a normalised
    repository-relative path; such an entry is read nowhere. ``head_kind`` is
    None for a removed file, an invalid path, and when there is no head
    checkout. ``is_python`` and ``is_notebook`` are set only for a regular
    file at the head: Python by suffix or shebang, a notebook by its
    ``.ipynb`` suffix.
    """

    change: ChangedFile
    valid: bool
    head_kind: PathKind | None
    is_python: bool = False
    is_notebook: bool = False


NOTEBOOK_SUFFIX = ".ipynb"


def _is_python_at_head(head_dir: Path, path: str) -> bool:
    try:
        prefix = read_prefix(head_dir, path)
    except (UnsafePathError, OSError):
        return False
    return is_python_file(path, prefix)


def classify_changed(ctx: ReviewContext) -> tuple[ChangedEntry, ...]:
    """One entry per ``ctx.changed_files`` item, in the same order."""
    entries: list[ChangedEntry] = []
    for change in ctx.changed_files:
        valid = validate_repo_path(change.path)
        if change.previous_path is not None:
            valid = valid and validate_repo_path(change.previous_path)
        head_kind: PathKind | None = None
        is_python = is_notebook = False
        if valid and change.status != "removed" and ctx.head_dir is not None:
            head_kind = classify_path(ctx.head_dir, change.path)
            if head_kind is PathKind.REGULAR:
                is_notebook = change.path.lower().endswith(NOTEBOOK_SUFFIX)
                is_python = _is_python_at_head(ctx.head_dir, change.path)
        entries.append(
            ChangedEntry(
                change=change,
                valid=valid,
                head_kind=head_kind,
                is_python=is_python,
                is_notebook=is_notebook,
            )
        )
    return tuple(entries)


PYTHON_TARGET_SCANNERS = frozenset({Scanner.SEMGREP, Scanner.BANDIT})
"""Scanners given the changed Python files (D-13)."""


def _side_targets(
    entries: Sequence[ChangedEntry],
    side: Side,
    *,
    python_only: bool = False,
    dependency_only: bool = False,
) -> list[Target]:
    targets: list[Target] = []
    for entry in entries:
        change = entry.change
        if not entry.valid or change.status == "removed":
            continue
        if entry.head_kind is not PathKind.REGULAR:
            continue
        if python_only and (not entry.is_python or entry.is_notebook):
            continue
        if dependency_only and not is_osv_dependency_file(change.path):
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

    Gitleaks: every changed regular file. Semgrep and Bandit: the changed
    regular Python files that are not notebooks. OSV-Scanner: the changed
    regular files whose name it recognises (``is_osv_dependency_file``; the
    name at the head decides, on both sides). On the merge-base side a
    modified or renamed file is read from its previous path, and Gitleaks also
    gets the deleted files, after the others. ``max_file_bytes``
    is not applied here: an over-cap Python file stays a target and the copy
    into the workspace refuses it, so its evidence says why (D-32).
    """
    del max_file_bytes
    found: list[Target] = []
    if scanner is Scanner.GITLEAKS:
        found = _side_targets(entries, side, python_only=False)
    elif scanner in PYTHON_TARGET_SCANNERS:
        found = _side_targets(entries, side, python_only=True)
    elif scanner is Scanner.OSV:
        found = _side_targets(entries, side, dependency_only=True)
    found.sort(key=lambda t: t.path)
    if scanner is Scanner.GITLEAKS and side is Side.BASE:
        found.extend(_deleted_targets(entries, {target.path for target in found}))
    return tuple(found)


def _deleted_targets(entries: Sequence[ChangedEntry], taken: Collection[str]) -> list[Target]:
    """The deleted files, sorted, but for a path that is a target already. They
    have no result at the head to compare with. They are read so that the text
    of a deleted file is shown to a model only when it holds no secret."""
    gone = {e.change.path for e in entries if e.valid and e.change.status == "removed"}
    return [Target(path, path) for path in sorted(gone - set(taken))]
