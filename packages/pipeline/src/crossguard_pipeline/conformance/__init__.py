"""Conformance checks against the default-branch manifest (spec 5.2 step 3).

Every finding here is a ``policy`` finding with source ``manifest_check``,
built by ``manifest_check_pending``.
"""

from .anchors import (
    TRUST_ANCHOR_RULE_PREFIX,
    AnchorState,
    anchor_state,
    anchor_states,
    definition_digest,
    definition_lines,
    reference_root,
    trust_anchor_pending,
)
from .fastapi_routes import (
    Route,
    RouteConstruct,
    RouteTable,
    UnresolvableRoute,
    extract_route_table,
)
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
from .pytree import (
    Binding,
    BindingKind,
    PythonTree,
    Symbol,
    Unresolved,
    definition_node,
    resolve_in_module,
    resolve_module_value,
    resolve_qualified_name,
    scope_bindings,
)

__all__ = [
    "DOCUMENT",
    "HANDLED_FIELDS",
    "MANIFEST_INVALID_RULE",
    "MANIFEST_MISSING_RULE",
    "MANIFEST_PATH",
    "PROTECTED_RULE_PREFIX",
    "STAGE_TOOL",
    "TRUST_ANCHOR_RULE_PREFIX",
    "AnchorState",
    "Binding",
    "BindingKind",
    "ManifestChange",
    "ManifestDirection",
    "PythonTree",
    "Route",
    "RouteConstruct",
    "RouteTable",
    "Symbol",
    "UnresolvableRoute",
    "Unresolved",
    "anchor_state",
    "anchor_states",
    "changed_paths",
    "compare_manifest_sources",
    "compare_manifests",
    "definition_digest",
    "definition_lines",
    "definition_node",
    "extract_route_table",
    "manifest_check_pending",
    "manifest_status_pending",
    "protected_file_pending",
    "reference_root",
    "resolve_in_module",
    "resolve_module_value",
    "resolve_qualified_name",
    "scope_bindings",
    "trust_anchor_pending",
]
