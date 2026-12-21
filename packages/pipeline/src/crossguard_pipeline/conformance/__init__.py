"""Conformance checks against the default-branch manifest (spec 5.2 step 3).

Every finding here is a ``policy`` finding with source ``manifest_check``,
built by ``manifest_check_pending``.
"""

from .manifest_diff import (
    DOCUMENT,
    HANDLED_FIELDS,
    ManifestChange,
    ManifestDirection,
    compare_manifest_sources,
    compare_manifests,
)
from .policy import STAGE_TOOL, manifest_check_pending
from .protected import (
    MANIFEST_INVALID_RULE,
    MANIFEST_MISSING_RULE,
    MANIFEST_PATH,
    PROTECTED_RULE_PREFIX,
    changed_paths,
    manifest_status_pending,
    protected_file_pending,
)

__all__ = [
    "DOCUMENT",
    "HANDLED_FIELDS",
    "MANIFEST_INVALID_RULE",
    "MANIFEST_MISSING_RULE",
    "MANIFEST_PATH",
    "PROTECTED_RULE_PREFIX",
    "STAGE_TOOL",
    "ManifestChange",
    "ManifestDirection",
    "changed_paths",
    "compare_manifest_sources",
    "compare_manifests",
    "manifest_check_pending",
    "manifest_status_pending",
    "protected_file_pending",
]
