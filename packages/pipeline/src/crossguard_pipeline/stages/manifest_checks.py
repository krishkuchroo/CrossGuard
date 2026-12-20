"""manifest_checks: conformance against the default-branch manifest."""

from __future__ import annotations

from crossguard_contracts import Finding

from ..types import ReviewContext


def manifest_checks(ctx: ReviewContext) -> tuple[Finding, ...]:
    """Stub: reports nothing, not even a missing manifest.

    Final behaviour (spec 5.2 step 3): route-auth check with default deny;
    changes to protected files and trust anchors classed tighten or loosen.
    """
    del ctx
    return ()
