"""scan: deterministic scanners, coverage ledger, differential (spec 5.2 step 2).

``scan`` runs ``scan_one`` for every scanner and then ``assemble_scan``. A
driver that fans scanners out (one Temporal activity each) calls ``scan_one``
per scanner and ``assemble_scan`` once; ``ScannerRun`` holds only contracts,
primitives and artifact references, so it can cross a process boundary.

Each scanner sees only the pull request's changed files, copied into a
private workspace from the head and merge-base checkouts. Raw tool output is
stored unmodified in ``ctx.artifact_dir`` under its SHA-256; that output can
hold source text from flagged lines, so the directory is sensitive storage,
owned by the driver and never published. A ``Finding`` carries no snippet or
message text, only rule, file, lines and a reference into the stored output.
"""

from __future__ import annotations

import dataclasses
import tempfile
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from crossguard_contracts import (
    FindingKind,
    FindingSource,
    LineRange,
    Novelty,
    SizeLimits,
    SurfaceClass,
)

from ..scanning.differential import mark_novelty
from ..scanning.execute import run_scanner
from ..scanning.findings import PendingFinding, build_findings, policy_pending, severity_for
from ..scanning.ledger import build_ledger
from ..scanning.model import RawResult, RunStatus, ScanConfig, Scanner, ScannerRun, Side
from ..scanning.targets import classify_changed, targets_for
from ..types import ReviewContext, ScanResult

ARTIFACT_PREFIX = "crossguard-artifacts-"
NO_MERGE_BASE = "no-merge-base-checkout"


def _max_file_bytes(ctx: ReviewContext) -> int:
    if ctx.manifest is not None:
        return ctx.manifest.gate.limits.max_file_bytes
    return SizeLimits().max_file_bytes


def _artifact_dir(ctx: ReviewContext) -> Path:
    if ctx.artifact_dir is not None:
        return ctx.artifact_dir
    return Path(tempfile.mkdtemp(prefix=ARTIFACT_PREFIX))


def scan(ctx: ReviewContext, *, config: ScanConfig | None = None) -> ScanResult:
    """Scan the pull request's changed files and account for every one of them."""
    if not ctx.changed_files:
        return ScanResult()
    config = config or ScanConfig()
    if ctx.artifact_dir is None:
        ctx = dataclasses.replace(ctx, artifact_dir=_artifact_dir(ctx))
    run_ctx, run_config = ctx, config

    def one(scanner: Scanner) -> ScannerRun:
        return scan_one(run_ctx, scanner, config=run_config)

    with ThreadPoolExecutor(max_workers=max(1, config.max_workers)) as pool:
        runs = list(pool.map(one, list(Scanner)))
    return assemble_scan(ctx, runs, config=config)


def scan_one(
    ctx: ReviewContext, scanner: Scanner, *, config: ScanConfig | None = None
) -> ScannerRun:
    """One scanner's head and merge-base runs. Never raises."""
    config = config or ScanConfig()
    if ctx.head_dir is None:
        return ScannerRun(scanner=scanner, head=None, base=None)
    artifact_dir = _artifact_dir(ctx)
    max_bytes = _max_file_bytes(ctx)
    entries = classify_changed(ctx)
    head_targets = targets_for(scanner, entries, side=Side.HEAD, max_file_bytes=max_bytes)
    if not head_targets:
        return ScannerRun(scanner=scanner, head=None, base=None)
    head = run_scanner(
        scanner,
        ctx.head_dir,
        head_targets,
        side=Side.HEAD,
        config=config,
        artifact_dir=artifact_dir,
        default_branch_dir=ctx.default_branch_dir,
        max_file_bytes=max_bytes,
    )
    if ctx.merge_base_dir is None:
        return ScannerRun(scanner=scanner, head=head, base=None, base_unavailable=NO_MERGE_BASE)
    base_targets = targets_for(scanner, entries, side=Side.BASE, max_file_bytes=max_bytes)
    base = None
    if base_targets:
        base = run_scanner(
            scanner,
            ctx.merge_base_dir,
            base_targets,
            side=Side.BASE,
            config=config,
            artifact_dir=artifact_dir,
            default_branch_dir=ctx.default_branch_dir,
            max_file_bytes=max_bytes,
        )
    return ScannerRun(scanner=scanner, head=head, base=base)


def _on_production(ctx: ReviewContext, path: str) -> bool:
    if ctx.manifest is None:
        return True
    return ctx.manifest.surface_for(path) is SurfaceClass.PRODUCTION


def _scanner_pending(ctx: ReviewContext, raw: RawResult, novelty_value: Novelty) -> PendingFinding:
    severity, cwe = severity_for(
        raw.finding_class,
        raw.cwes,
        raw.tool_rating,
        on_production=_on_production(ctx, raw.file),
    )
    return PendingFinding(
        fingerprint=raw.fingerprint,
        source=FindingSource.SCANNER,
        finding_class=raw.finding_class,
        kind=FindingKind.SCANNER_FINDING,
        tool=raw.scanner.value,
        rule_id=raw.rule_id,
        severity=severity,
        novelty=novelty_value,
        cwe=cwe,
        tool_severity=raw.tool_rating,
        file=raw.file,
        lines=None if raw.lines is None else LineRange(start=raw.lines[0], end=raw.lines[1]),
        column=raw.column,
        enclosing_function=raw.enclosing_function,
        sca=raw.sca,
        sarif_ref=raw.sarif_ref,
    )


def assemble_scan(
    ctx: ReviewContext, runs: Sequence[ScannerRun], *, config: ScanConfig | None = None
) -> ScanResult:
    """Findings, ledger and SARIF references from the per-scanner runs."""
    del config
    pending: list[PendingFinding] = []
    sarif_refs: set[str] = set()
    for run in runs:
        head, base = run.head, run.base
        for side_run in (head, base):
            if side_run is not None:
                sarif_refs.update(side_run.sarif_refs)
        if head is None:
            continue
        if head.status is not RunStatus.OK:
            kind = (
                FindingKind.TOOL_TIMEOUT
                if head.status is RunStatus.TOOL_TIMEOUT
                else FindingKind.TOOL_ERROR
            )
            pending.append(policy_pending(kind, tool=run.scanner.value, rule_id=head.reason))
            continue
        base_results = None
        if base is not None and base.status is RunStatus.OK and run.base_unavailable == "":
            base_results = base.results
        novelty = mark_novelty(head.results, base_results)
        pending.extend(
            _scanner_pending(ctx, raw, mark)
            for raw, mark in zip(head.results, novelty, strict=True)
        )
    entries = classify_changed(ctx)
    return ScanResult(
        findings=build_findings(pending),
        coverage=build_ledger(entries, runs),
        sarif_refs=tuple(sorted(sarif_refs)),
    )
