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
from ..scanning.execute import OVER_SIZE_CAP, run_scanner
from ..scanning.findings import PendingFinding, build_findings, policy_pending, severity_for
from ..scanning.fs import PathKind
from ..scanning.ledger import base_failure, build_ledger, gitleaks_allowlist_gaps
from ..scanning.model import (
    TOOL_PINS,
    RawResult,
    RunStatus,
    ScanConfig,
    Scanner,
    ScannerRun,
    Side,
    ToolRun,
)
from ..scanning.targets import ChangedEntry, classify_changed, targets_for
from ..types import ReviewContext, ScanResult

ARTIFACT_PREFIX = "crossguard-artifacts-"
NO_MERGE_BASE = "no-merge-base-checkout"
VERSION_MISMATCH = "version-mismatch"
STAGE_TOOL = "crossguard"
NO_HEAD_CHECKOUT = "no-head-checkout"
INVALID_PATH = "invalid-path"
MISSING_AT_HEAD = "missing-at-head"
NOTEBOOK = "notebook"
UNSCANNABLE_RULES: dict[PathKind, str] = {
    PathKind.SYMLINK: "symlink",
    PathKind.DIRECTORY: "submodule-or-directory",
    PathKind.OTHER: "not-regular-file",
}


def _pinned(scanner: Scanner, version: str | None) -> bool:
    if version is None:
        return False
    return version.strip().removeprefix("v") == TOOL_PINS[scanner.value]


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
    """One scanner's head and merge-base runs. Never raises: a failure is a ToolRun."""
    try:
        return _scan_one(ctx, scanner, config or ScanConfig())
    except Exception:
        head = ToolRun(
            scanner=scanner,
            side=Side.HEAD,
            status=RunStatus.TOOL_ERROR,
            reason="internal-error",
            version=None,
            targets=(),
        )
        return ScannerRun(scanner=scanner, head=head, base=None)


def _scan_one(ctx: ReviewContext, scanner: Scanner, config: ScanConfig) -> ScannerRun:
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
    cap_skipped = tuple(
        e.path for e in head.evidence if not e.analysed and e.reason == OVER_SIZE_CAP
    )
    if ctx.merge_base_dir is None:
        return ScannerRun(
            scanner=scanner,
            head=head,
            base=None,
            base_unavailable=NO_MERGE_BASE,
            cap_skipped=cap_skipped,
        )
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
    return ScannerRun(scanner=scanner, head=head, base=base, cap_skipped=cap_skipped)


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


def _entry_findings(ctx: ReviewContext, entries: Sequence[ChangedEntry]) -> list[PendingFinding]:
    """Blocking findings for changed paths no scanner can be trusted to cover.

    No head checkout at all is one tool_error. A path that is not a normalised
    repository-relative path, or that is a symlink, a directory (a submodule
    gitlink), a non-regular file or a notebook at the head, is
    unscannable_content; a changed file that is not at the head is a
    tool_error. A removed file is none of these.
    """
    pending: list[PendingFinding] = []
    if ctx.changed_files and ctx.head_dir is None:
        pending.append(
            policy_pending(FindingKind.TOOL_ERROR, tool=STAGE_TOOL, rule_id=NO_HEAD_CHECKOUT)
        )
    for entry in entries:
        path = entry.change.path
        if not entry.valid:
            pending.append(
                policy_pending(
                    FindingKind.UNSCANNABLE_CONTENT, tool=STAGE_TOOL, rule_id=INVALID_PATH
                )
            )
            continue
        kind = entry.head_kind
        if entry.change.status == "removed" or kind is None:
            continue
        if kind is PathKind.MISSING:
            pending.append(
                policy_pending(
                    FindingKind.TOOL_ERROR, tool=STAGE_TOOL, rule_id=MISSING_AT_HEAD, file=path
                )
            )
        elif kind in UNSCANNABLE_RULES:
            pending.append(
                policy_pending(
                    FindingKind.UNSCANNABLE_CONTENT,
                    tool=STAGE_TOOL,
                    rule_id=UNSCANNABLE_RULES[kind],
                    file=path,
                )
            )
        elif entry.is_notebook:
            pending.append(
                policy_pending(
                    FindingKind.UNSCANNABLE_CONTENT, tool=STAGE_TOOL, rule_id=NOTEBOOK, file=path
                )
            )
    return pending


def _sast_gaps(ctx: ReviewContext, entries: Sequence[ChangedEntry]) -> list[str]:
    """Changed regular non-Python files on a production surface, in changed-file order."""
    return [
        entry.change.path
        for entry in entries
        if entry.valid
        and entry.change.status != "removed"
        and entry.head_kind is PathKind.REGULAR
        and not entry.is_python
        and _on_production(ctx, entry.change.path)
    ]


def _files_not_analysed(
    entries: Sequence[ChangedEntry], sast_gaps: Sequence[str], allowlist_gaps: Sequence[str]
) -> tuple[str, ...]:
    listed = set(sast_gaps) | set(allowlist_gaps)
    seen: set[str] = set()
    ordered: list[str] = []
    for entry in entries:
        path = entry.change.path
        if path in listed and path not in seen:
            seen.add(path)
            ordered.append(path)
    ordered.extend(sorted(listed - seen))
    return tuple(ordered)


def assemble_scan(
    ctx: ReviewContext, runs: Sequence[ScannerRun], *, config: ScanConfig | None = None
) -> ScanResult:
    """Findings, ledger and SARIF references from the per-scanner runs.

    A head run that failed is one tool_error or tool_timeout finding; a
    merge-base run that failed or was unavailable is none, and every head
    result of that scanner is then new. With ``enforce_pins``, a head run
    whose tool reported a version other than its pin, or none, is one
    tool_error ``version-mismatch`` and its results stay. Changed paths that
    no scanner can cover are findings of their own (``_entry_findings``).
    """
    config = config or ScanConfig()
    entries = classify_changed(ctx)
    pending: list[PendingFinding] = _entry_findings(ctx, entries)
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
        if config.enforce_pins and head.targets and not _pinned(run.scanner, head.version):
            pending.append(
                policy_pending(
                    FindingKind.TOOL_ERROR, tool=run.scanner.value, rule_id=VERSION_MISMATCH
                )
            )
        base_results = None
        if base is not None and not base_failure(run):
            base_results = base.results
        novelty = mark_novelty(head.results, base_results)
        pending.extend(
            _scanner_pending(ctx, raw, mark)
            for raw, mark in zip(head.results, novelty, strict=True)
        )
    sast_gaps = _sast_gaps(ctx, entries)
    return ScanResult(
        findings=build_findings(pending),
        coverage=build_ledger(
            entries, runs, head_checkout=ctx.head_dir is not None, sast_gaps=sast_gaps
        ),
        sarif_refs=tuple(sorted(sarif_refs)),
        files_not_analysed=_files_not_analysed(entries, sast_gaps, gitleaks_allowlist_gaps(runs)),
    )
