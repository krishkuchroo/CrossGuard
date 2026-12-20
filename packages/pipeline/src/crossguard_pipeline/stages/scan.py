"""scan: deterministic scanners, coverage ledger, differential."""

from __future__ import annotations

from ..types import ReviewContext, ScanResult


def scan(ctx: ReviewContext) -> ScanResult:
    """Stub: runs no tool and reports no finding.

    Final behaviour (spec 5.2 step 2): Gitleaks, Semgrep, Bandit and OSV-Scanner
    with hardened configuration; every changed file accounted for in the
    coverage ledger; findings marked new or pre-existing.
    """
    del ctx
    return ScanResult()
