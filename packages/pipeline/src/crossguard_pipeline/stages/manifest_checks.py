"""manifest_checks: conformance against the default-branch manifest (spec 5.2 step 3)."""

from __future__ import annotations

from crossguard_contracts import Finding, Manifest

from ..conformance.protected import manifest_status_pending, protected_file_pending
from ..scanning.findings import PendingFinding, build_findings
from ..types import ReviewContext


def manifest_checks(ctx: ReviewContext) -> tuple[Finding, ...]:
    """Policy findings from the manifest checks.

    The judging manifest is always ``ctx.manifest``, read from the default
    branch; with none, one ``manifest_missing`` or ``manifest_invalid`` finding
    is reported and the remaining checks run against ``Manifest()`` (contract
    defaults: default protected files, every path production, no route rules).
    The pull request's own ``security-arch.yaml`` is never used to judge.

    Implemented so far: the manifest status and changed protected files.
    Not yet implemented: the manifest comparison, trust anchors and route auth.

    All pending findings go through one ``build_findings`` call, so finding ids
    are assigned over the whole stage.
    """
    manifest = ctx.manifest or Manifest()
    pending: list[PendingFinding] = []
    status = manifest_status_pending(ctx)
    if status is not None:
        pending.append(status)
    pending.extend(protected_file_pending(manifest, ctx.changed_files))
    # Later checks append their pending findings here, before build_findings:
    # trust-anchor changes, then route-auth violations.
    return build_findings(pending)
