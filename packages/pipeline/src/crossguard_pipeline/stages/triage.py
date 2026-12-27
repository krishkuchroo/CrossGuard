"""triage: path suppression and escalation triggers (spec 5.2 step 4)."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from crossguard_contracts import (
    EscalationTrigger,
    Finding,
    FindingClass,
    FindingSource,
    Manifest,
    Novelty,
    SurfaceClass,
    match_any,
)

from ..analysis.imports import build_import_graph
from ..analysis.pysource import is_python_file
from ..conformance.fastapi_routes import Route, RouteTable
from ..conformance.protected import changed_paths
from ..conformance.pytree import Symbol, resolve_qualified_name
from ..conformance.route_check import RouteTables, route_tables, span_touched
from ..escalation import new_direct_dependencies, serialization_touched
from ..scanning.fs import read_regular, validate_repo_path
from ..types import ReviewContext, TriageResult

SECURITY_REVIEW_LABEL = "security-review"
"""The pull request label that calls for model analysis."""


@dataclass(frozen=True)
class _TriageInputs:
    """What every trigger predicate may read."""

    ctx: ReviewContext
    manifest: Manifest
    findings: tuple[Finding, ...]
    suppressed: frozenset[str]
    changed: tuple[str, ...]
    routes: RouteTables | None = None
    """Computed once per call, only when a route trigger is enabled, there is a
    head checkout and the pull request changes files."""


def _is_production(manifest: Manifest) -> Callable[[str], bool]:
    def check(path: str) -> bool:
        return validate_repo_path(path) and manifest.surface_for(path) is SurfaceClass.PRODUCTION

    return check


def _suppression_candidate(manifest: Manifest, finding: Finding) -> bool:
    """Only a Python file (by suffix: the import closure is Python-only, and
    an empty head makes ``is_python_file`` ignore shebangs) can be suppressed."""
    file = finding.file
    return (
        finding.finding_class is FindingClass.SAST
        and finding.source is FindingSource.SCANNER
        and file is not None
        and validate_repo_path(file)
        and is_python_file(file, b"")
        and manifest.surface_for(file) is not SurfaceClass.PRODUCTION
    )


def _production_closure(head_dir: Path | None, manifest: Manifest) -> frozenset[str] | None:
    """Files a production module reaches by import at the head; ``None`` when unknown."""
    if head_dir is None:
        return None
    try:
        graph = build_import_graph(head_dir, max_bytes=manifest.gate.limits.max_file_bytes)
    except OSError:
        return None
    return graph.production_closure(_is_production(manifest))


def _suppressed_by_path(
    ctx: ReviewContext, manifest: Manifest, findings: tuple[Finding, ...]
) -> tuple[str, ...]:
    """Ids of SAST scanner findings in a Python file on a non-production
    surface outside the production import closure. Without a manifest, or
    when the closure cannot be built, nothing is suppressed."""
    if ctx.manifest is None:
        return ()
    candidates = [f for f in findings if _suppression_candidate(manifest, f)]
    if not candidates:
        return ()
    closure = _production_closure(ctx.head_dir, manifest)
    if closure is None:
        return ()
    ids = (f.finding_id for f in candidates if f.file not in closure)
    return tuple(dict.fromkeys(ids))


def _new_sast_ids(inputs: _TriageInputs) -> tuple[str, ...]:
    ids = (
        f.finding_id
        for f in inputs.findings
        if f.novelty is Novelty.NEW
        and f.finding_class is FindingClass.SAST
        and f.finding_id not in inputs.suppressed
    )
    return tuple(dict.fromkeys(ids))


def _fires_new_sast_finding(inputs: _TriageInputs) -> bool:
    return bool(_new_sast_ids(inputs))


def _fires_sensitive_path(inputs: _TriageInputs) -> bool:
    patterns = inputs.manifest.sensitive_paths
    return any(match_any(patterns, path) for path in inputs.changed)


def _fires_security_review_label(inputs: _TriageInputs) -> bool:
    return SECURITY_REVIEW_LABEL in inputs.ctx.pr.labels


_ROUTE_TRIGGERS = frozenset({EscalationTrigger.ROUTE_CHANGE, EscalationTrigger.AUTH_CHANGE})


def _route_keys(table: RouteTable) -> frozenset[tuple[str, str, str, str]]:
    return frozenset((r.method, r.path, r.file, r.handler) for r in table.routes)


@dataclass(frozen=True)
class _Comparable:
    tables: RouteTables
    head: RouteTable
    base: RouteTable


def _comparable(inputs: _TriageInputs) -> _Comparable | bool:
    """The tables to compare, or the answer without a comparison: False when
    nothing changed, True for changed files with no head or no merge-base
    checkout (toward escalation)."""
    if not inputs.ctx.changed_files:
        return False
    tables = inputs.routes
    if tables is None or tables.head is None or tables.base is None:
        return True
    return _Comparable(tables, tables.head, tables.base)


def _fires_route_change(inputs: _TriageInputs) -> bool:
    found = _comparable(inputs)
    if isinstance(found, bool):
        return found
    if _route_keys(found.head) != _route_keys(found.base):
        return True
    touches = span_touched(inputs.ctx.changed_files, found.tables)
    if any(touches(r.file, r.span) for r in found.head.routes):
        return True
    changed = set(inputs.changed)
    constructs = (*found.head.unresolvable, *found.base.unresolvable)
    return any(c.file is None or c.file in changed for c in constructs)


def _dependency_sets(
    routes: tuple[Route, ...],
) -> dict[tuple[str, str], frozenset[frozenset[Symbol]]]:
    grouped: dict[tuple[str, str], set[frozenset[Symbol]]] = {}
    for route in routes:
        grouped.setdefault((route.method, route.path), set()).add(route.dependencies)
    return {key: frozenset(sets) for key, sets in grouped.items()}


def _fires_auth_change(inputs: _TriageInputs) -> bool:
    patterns = inputs.manifest.human_approval_paths
    if any(match_any(patterns, path) for path in inputs.changed):
        return True
    found = _comparable(inputs)
    if isinstance(found, bool):
        return found
    tables = found.tables
    changed = set(inputs.changed)
    for name in inputs.manifest.effective_trust_anchors().auth_dependencies:
        at_head = resolve_qualified_name(tables.head_tree, name)
        at_reference = resolve_qualified_name(tables.reference_tree, name)
        if at_head != at_reference:
            return True  # moved, shadowed or made unresolvable on one side
        files = {s.file for s in (at_head, at_reference) if isinstance(s, Symbol)}
        if files & changed:
            return True
    head_sets = _dependency_sets(found.head.routes)
    base_sets = _dependency_sets(found.base.routes)
    return any(base_sets[key] != deps for key, deps in head_sets.items() if key in base_sets)


def _fires_serialization_change(inputs: _TriageInputs) -> bool:
    ctx = inputs.ctx
    limit = inputs.manifest.gate.limits.max_file_bytes
    for changed in ctx.changed_files:
        if changed.status == "removed" or not validate_repo_path(changed.path):
            continue
        try:
            if ctx.head_dir is None:
                raise OSError
            head = read_regular(ctx.head_dir, changed.path, max_bytes=limit)
        except OSError:
            if is_python_file(changed.path, b""):
                return True  # unreadable Python at the head: toward escalation
            continue
        if not is_python_file(changed.path, head[:256]):
            continue
        base: bytes | None = None
        previous = changed.previous_path or changed.path
        if changed.status != "added" and ctx.merge_base_dir is not None:
            try:
                base = read_regular(ctx.merge_base_dir, previous, max_bytes=limit)
            except OSError:
                base = None
        if serialization_touched(base, head):
            return True
    return False


def _fires_new_direct_dependency(inputs: _TriageInputs) -> bool:
    limit = inputs.manifest.gate.limits.max_file_bytes
    return bool(new_direct_dependencies(inputs.ctx, limit))


_TRIGGERS: Mapping[EscalationTrigger, Callable[[_TriageInputs], bool]] = {
    EscalationTrigger.NEW_SAST_FINDING: _fires_new_sast_finding,
    EscalationTrigger.SENSITIVE_PATH: _fires_sensitive_path,
    EscalationTrigger.ROUTE_CHANGE: _fires_route_change,
    EscalationTrigger.AUTH_CHANGE: _fires_auth_change,
    EscalationTrigger.SERIALIZATION_CHANGE: _fires_serialization_change,
    EscalationTrigger.NEW_DIRECT_DEPENDENCY: _fires_new_direct_dependency,
    EscalationTrigger.SECURITY_REVIEW_LABEL: _fires_security_review_label,
}
"""The trigger table, one predicate per ``EscalationTrigger``."""


def triage(
    ctx: ReviewContext,
    findings: tuple[Finding, ...],
    *,
    base_secret_files: tuple[str, ...] | None = None,
) -> TriageResult:
    """Record path suppression and the escalation triggers that fired.

    ``findings`` comes back unchanged and in order; triage never drops a
    finding and never writes a resolution (the gate does).

    Path suppression: a finding with class ``sast`` and source ``scanner``
    whose file is a Python file (``.py``, ``.pyi`` or ``.pyw``), is on a
    non-production surface and is not in the static import closure of the
    head's production modules has its id listed in ``suppressed_by_path``.
    The closure is Python-only, so a finding in any other file (a ``.js`` test
    helper, a suffix-less script) is never listed. Secret, dependency and
    policy findings are never listed. With no manifest, no head checkout, or
    an import graph that cannot be built, nothing is suppressed. A non-literal
    dynamic import is not followed (``analysis.imports``), so a file loaded
    only that way can be suppressed.

    Triggers: only those enabled in ``manifest.gate.escalation_triggers`` (all
    of them when there is no manifest) are evaluated, and those that fire are
    listed in ``EscalationTrigger`` order, each once:

    * ``new_sast_finding``: a new, unsuppressed SAST finding (its ids are
      ``escalated_finding_ids``);
    * ``sensitive_path``: a changed path matches ``sensitive_paths``;
    * ``route_change``: the head and merge-base route tables differ on
      ``(method, path, file, handler)``, the diff touches a head route's span,
      or a changed path holds an unresolvable route construct;
    * ``auth_change``: a changed path matches ``human_approval_paths``, is the
      head or reference definition file of an effective auth dependency (or
      that dependency resolves differently on the two sides), or a route keyed
      by ``(method, path)`` has a different dependency set at base and head;
    * ``serialization_change``: changed lines of a head Python file touch
      serialization code (``escalation.serialization_touched``);
    * ``new_direct_dependency``: ``escalation.new_direct_dependencies`` is
      non-empty;
    * ``security_review_label``: the pull request carries the label.

    ``base_secret_files`` is ``ScanResult.base_secret_files``, handed on as it
    is. A driver that does not pass it gets a run in which no removed line is
    shown to a model.

    Route tables are read once per call, only when a route trigger is enabled
    and files changed. Changed files with no head or no merge-base checkout
    fire both route triggers (toward escalation).

    Stated gaps: ``-r`` and ``-c`` includes in requirement files are not
    followed; route-table gaps are those of ``conformance.fastapi_routes``
    (re-exported routers unresolved, conditional includes add no edge).
    """
    manifest = ctx.manifest or Manifest()
    suppressed = _suppressed_by_path(ctx, manifest, findings)
    enabled = (
        frozenset(EscalationTrigger)
        if ctx.manifest is None
        else frozenset(manifest.gate.escalation_triggers)
    )
    routes = (
        route_tables(ctx, manifest)
        if enabled & _ROUTE_TRIGGERS and ctx.head_dir is not None and ctx.changed_files
        else None
    )
    inputs = _TriageInputs(
        ctx=ctx,
        manifest=manifest,
        findings=findings,
        suppressed=frozenset(suppressed),
        changed=changed_paths(ctx.changed_files),
        routes=routes,
    )
    fired: list[EscalationTrigger] = []
    for trigger in EscalationTrigger:
        predicate = _TRIGGERS.get(trigger)
        if trigger in enabled and predicate is not None and predicate(inputs):
            fired.append(trigger)
    escalated = _new_sast_ids(inputs) if EscalationTrigger.NEW_SAST_FINDING in fired else ()
    return TriageResult(
        findings=findings,
        suppressed_by_path=suppressed,
        escalated_finding_ids=escalated,
        triggers=tuple(fired),
        base_secret_files=base_secret_files,
    )
