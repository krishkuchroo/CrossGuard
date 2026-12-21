"""manifest_checks: conformance against the default-branch manifest (spec 5.2 step 3)."""

from __future__ import annotations

from pathlib import Path

from crossguard_contracts import Finding, FindingKind, Manifest

from ..conformance.anchors import (
    anchor_states,
    definition_lines,
    reference_root,
    trust_anchor_pending,
)
from ..conformance.manifest_diff import (
    DOCUMENT,
    ManifestChange,
    ManifestDirection,
    compare_manifest_sources,
)
from ..conformance.policy import manifest_check_pending
from ..conformance.protected import (
    MANIFEST_PATH,
    changed_paths,
    manifest_status_pending,
    protected_file_pending,
)
from ..conformance.pytree import PythonTree
from ..scanning.findings import PendingFinding, build_findings
from ..scanning.fs import PathKind, classify_path, read_regular
from ..types import ReviewContext

MANIFEST_RULE_PREFIX = "manifest."
"""Followed by the changed field path, for example ``manifest.gate.mode``."""


class _Unreadable(Exception):
    """A checkout is absent or its manifest cannot be read as a regular file."""


def _read_manifest(root: Path | None, max_bytes: int) -> bytes | None:
    """The bytes of ``security-arch.yaml`` under ``root``; ``None`` when absent."""
    if root is None:
        raise _Unreadable
    try:
        if classify_path(root, MANIFEST_PATH) is PathKind.MISSING:
            return None
        return read_regular(root, MANIFEST_PATH, max_bytes=max_bytes)
    except OSError as exc:  # UnsafePathError is an OSError
        raise _Unreadable from exc


def _manifest_changes(ctx: ReviewContext, manifest: Manifest) -> tuple[ManifestChange, ...]:
    limit = manifest.gate.limits.max_file_bytes
    try:
        base = _read_manifest(ctx.merge_base_dir, limit)
        head = _read_manifest(ctx.head_dir, limit)
    except _Unreadable:
        return (ManifestChange(DOCUMENT, ManifestDirection.LOOSENED),)
    return compare_manifest_sources(base, head)


def manifest_change_pending(ctx: ReviewContext, manifest: Manifest) -> list[PendingFinding]:
    """One ``manifest_tightened`` or ``manifest_loosened`` finding per changed
    field path when the pull request changes ``security-arch.yaml``.

    The merge-base and head files are compared as data; neither judges. A
    missing checkout, or a file that cannot be read as a regular file within
    ``manifest.gate.limits.max_file_bytes``, is one loosening at ``document``.
    Raw keys from either file reach only the fingerprint.
    """
    if MANIFEST_PATH not in changed_paths(ctx.changed_files):
        return []
    pending: list[PendingFinding] = []
    for change in _manifest_changes(ctx, manifest):
        kind = (
            FindingKind.MANIFEST_TIGHTENED
            if change.direction is ManifestDirection.TIGHTENED
            else FindingKind.MANIFEST_LOOSENED
        )
        pending.append(
            manifest_check_pending(
                kind,
                MANIFEST_RULE_PREFIX + change.field_path,
                f"{kind.value}:{change.field_path}:{change.key}",
                file=MANIFEST_PATH,
            )
        )
    return pending


def _load_tree(root: Path | None, max_bytes: int) -> PythonTree | None:
    return None if root is None else PythonTree.load(root, max_bytes=max_bytes)


def manifest_checks(ctx: ReviewContext) -> tuple[Finding, ...]:
    """Policy findings from the manifest checks.

    The judging manifest is always ``ctx.manifest``, read from the default
    branch; with none, one ``manifest_missing`` or ``manifest_invalid`` finding
    is reported and the remaining checks run against ``Manifest()`` (contract
    defaults: default protected files, every path production, no route rules).
    The pull request's own ``security-arch.yaml`` is never used to judge.

    Implemented so far: the manifest status, changed protected files, the
    field-by-field comparison of a changed ``security-arch.yaml``, and changed
    trust anchors (D-14). Not yet implemented: route auth.

    All pending findings go through one ``build_findings`` call, so finding ids
    are assigned over the whole stage.
    """
    manifest = ctx.manifest or Manifest()
    pending: list[PendingFinding] = []
    status = manifest_status_pending(ctx)
    if status is not None:
        pending.append(status)
    pending.extend(protected_file_pending(manifest, ctx.changed_files))
    pending.extend(manifest_change_pending(ctx, manifest))
    if ctx.changed_files:
        # The trees are kept for the route-auth check, which runs over the same
        # head and reference trees. With no head checkout every anchor is
        # unresolvable at the head, so every anchor is a finding (fail closed).
        limit = manifest.gate.limits.max_file_bytes
        head_tree = _load_tree(ctx.head_dir, limit)
        reference_tree = _load_tree(reference_root(ctx), limit)
        states = anchor_states(ctx, manifest, head=head_tree, reference=reference_tree)
        pending.extend(
            trust_anchor_pending(
                states,
                changed_paths(ctx.changed_files),
                lambda symbol: definition_lines(head_tree, symbol),
            )
        )
        # Route-auth violations are appended here, before build_findings.
    return build_findings(pending)
