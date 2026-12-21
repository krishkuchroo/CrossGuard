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
from ..conformance.protected import changed_paths
from ..scanning.fs import validate_repo_path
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


def _is_production(manifest: Manifest) -> Callable[[str], bool]:
    def check(path: str) -> bool:
        return validate_repo_path(path) and manifest.surface_for(path) is SurfaceClass.PRODUCTION

    return check


def _suppression_candidate(manifest: Manifest, finding: Finding) -> bool:
    file = finding.file
    return (
        finding.finding_class is FindingClass.SAST
        and finding.source is FindingSource.SCANNER
        and file is not None
        and validate_repo_path(file)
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
    """Ids of SAST scanner findings on a non-production surface outside the
    production import closure. Without a manifest, or when the closure cannot
    be built, nothing is suppressed."""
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


_TRIGGERS: Mapping[EscalationTrigger, Callable[[_TriageInputs], bool]] = {
    EscalationTrigger.NEW_SAST_FINDING: _fires_new_sast_finding,
    EscalationTrigger.SENSITIVE_PATH: _fires_sensitive_path,
    EscalationTrigger.SECURITY_REVIEW_LABEL: _fires_security_review_label,
}
"""The trigger table. A trigger missing from it never fires."""


def triage(ctx: ReviewContext, findings: tuple[Finding, ...]) -> TriageResult:
    """Record path suppression and the escalation triggers that fired.

    ``findings`` comes back unchanged and in order; triage never drops a
    finding and never writes a resolution (the gate does).

    Path suppression: a finding with class ``sast`` and source ``scanner``
    whose file is on a non-production surface and is not in the static import
    closure of the head's production modules has its id listed in
    ``suppressed_by_path``. Secret, dependency and policy findings are never
    listed. With no manifest, no head checkout, or an import graph that cannot
    be built, nothing is suppressed.

    Triggers: only those enabled in ``manifest.gate.escalation_triggers`` (all
    of them when there is no manifest) are evaluated, and those that fire are
    listed in ``EscalationTrigger`` order, each once. Implemented so far:
    ``new_sast_finding`` (its finding ids are ``escalated_finding_ids``),
    ``sensitive_path`` and ``security_review_label``. ``route_change``,
    ``auth_change``, ``serialization_change`` and ``new_direct_dependency``
    are not in the trigger table yet and never fire.
    """
    manifest = ctx.manifest or Manifest()
    suppressed = _suppressed_by_path(ctx, manifest, findings)
    inputs = _TriageInputs(
        ctx=ctx,
        manifest=manifest,
        findings=findings,
        suppressed=frozenset(suppressed),
        changed=changed_paths(ctx.changed_files),
    )
    enabled = (
        frozenset(EscalationTrigger)
        if ctx.manifest is None
        else frozenset(manifest.gate.escalation_triggers)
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
    )
