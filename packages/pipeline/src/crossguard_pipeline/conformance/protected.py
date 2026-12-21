"""A missing or invalid manifest, and changes to protected files (spec 5.2 step 3b).

The manifest that judges a pull request is always the default branch's
(``ReviewContext.manifest``). The protected patterns come from that manifest
plus the contract's defaults, so the pull request cannot change which of its
own paths are protected. Both names of a rename are checked.
"""

from __future__ import annotations

from collections.abc import Sequence

from crossguard_contracts import FindingKind, Manifest, match_path

from ..scanning.findings import PendingFinding
from ..scanning.fs import PathKind, classify_path, validate_repo_path
from ..types import ChangedFile, ReviewContext
from .policy import manifest_check_pending

MANIFEST_PATH = "security-arch.yaml"
"""Where the manifest lives, relative to the repository root."""

MANIFEST_MISSING_RULE = "manifest-missing"
MANIFEST_INVALID_RULE = "manifest-invalid"
PROTECTED_RULE_PREFIX = "protected-file:"
"""Followed by the protected pattern that matched."""


def changed_paths(changed: Sequence[ChangedFile]) -> tuple[str, ...]:
    """Every ``path`` and ``previous_path`` of the diff, deduplicated in first-seen order.

    Only paths ``validate_repo_path`` accepts are kept. An invalid path is
    already a blocking ``unscannable_content`` finding from the scan stage
    (rule ``invalid-path``), so dropping it here loses no signal.
    """
    seen: dict[str, None] = {}
    for entry in changed:
        for path in (entry.path, entry.previous_path):
            if path is not None and validate_repo_path(path):
                seen.setdefault(path, None)
    return tuple(seen)


def manifest_status_pending(ctx: ReviewContext) -> PendingFinding | None:
    """One finding when the run has no manifest; ``None`` when it has one.

    ``manifest_missing`` when there is no default-branch checkout or no
    ``security-arch.yaml`` in it. Any file present at that path is
    ``manifest_invalid``: the driver passed no manifest, so whatever is there
    did not parse, did not validate, or could not be read as a regular file.
    """
    if ctx.manifest is not None:
        return None
    kind = FindingKind.MANIFEST_MISSING
    rule_id = MANIFEST_MISSING_RULE
    root = ctx.default_branch_dir
    if root is not None and classify_path(root, MANIFEST_PATH) is not PathKind.MISSING:
        kind = FindingKind.MANIFEST_INVALID
        rule_id = MANIFEST_INVALID_RULE
    return manifest_check_pending(kind, rule_id, kind.value)


def protected_file_pending(
    manifest: Manifest, changed: Sequence[ChangedFile]
) -> list[PendingFinding]:
    """One ``protected_file_changed`` finding per changed protected path.

    ``security-arch.yaml`` is left out: its changes are compared field by field.
    ``rule_id`` names the first pattern of ``manifest.effective_protected_files()``
    that matches; that pattern is default-branch or contract text, not the
    pull request's.
    """
    patterns = manifest.effective_protected_files()
    pending: list[PendingFinding] = []
    for path in changed_paths(changed):
        if path == MANIFEST_PATH:
            continue
        pattern = next((p for p in patterns if match_path(p, path)), None)
        if pattern is None:
            continue
        kind = FindingKind.PROTECTED_FILE_CHANGED
        pending.append(
            manifest_check_pending(
                kind, PROTECTED_RULE_PREFIX + pattern, f"{kind.value}:{path}", file=path
            )
        )
    return pending
