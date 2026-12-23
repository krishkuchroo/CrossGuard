"""``rescan``: the scanners on the patched tree, compared with the head scan
by fingerprint counts (D-15)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from typing import Final

from crossguard_contracts import Finding, FindingKind, SizeLimits

from ..scanning.execute import run_scanners
from ..scanning.model import RunStatus, ScanConfig, Scanner, Side
from ..scanning.targets import classify_changed, targets_for
from ..types import ReviewContext
from .outcome import Outcome, PatchDetail
from .tree import PatchedTree

RESCAN_SCANNERS: Final = (Scanner.GITLEAKS, Scanner.SEMGREP, Scanner.BANDIT)
"""OSV-Scanner is left out: a patch cannot touch a dependency file (D-13), so
its result cannot differ from the head scan's, and this function then needs
no network."""
ARTIFACTS: Final = "rescan"

_PASSED = Outcome(True)


def _refused(detail: PatchDetail) -> Outcome:
    return Outcome(False, detail.value)


def _max_file_bytes(ctx: ReviewContext) -> int:
    if ctx.manifest is not None:
        return ctx.manifest.gate.limits.max_file_bytes
    return SizeLimits().max_file_bytes


def rescan(
    ctx: ReviewContext,
    findings: Sequence[Finding],
    tree: PatchedTree,
    finding: Finding,
    *,
    config: ScanConfig | None = None,
) -> Outcome:
    """Whether Gitleaks, Semgrep and Bandit find nothing in the patched tree
    that the head scan did not find. ``findings`` are all findings of the run
    and ``finding`` is the proposal's target, whose file the patch changed.

    The targets are the head scan's (every changed regular file for Gitleaks,
    the changed Python files for Semgrep and Bandit), read from the patched
    tree. The target finding's file not among them is
    ``file-not-scanned-at-head``: it cannot be compared. A run that timed out
    is ``tool-timeout`` and one that failed ``tool-error``. A fingerprint the
    three runs hold more often than the run's scanner findings of the three
    tools, in any file, is ``new-finding``.

    Raw output of these runs can hold lines a model wrote. It is stored
    inside the patched workspace and removed with it; no reference to it is
    kept, and nothing is written to ``ctx.artifact_dir``.

    Anchors: the scanners' configuration is the image's and the default
    branch's (``ctx.default_branch_dir``), as for the head scan; nothing of
    the head checkout or of the patch configures a tool. The head counts come
    from findings the scan stage wrote. The patched tree is a workspace only
    this process writes.

    The whole body runs inside one guard that turns any exception into
    ``tool-error``. The guard can only refuse.
    """
    try:
        return _rescan(ctx, findings, tree, finding, config or ScanConfig())
    except Exception:
        return _refused(PatchDetail.TOOL_ERROR)


def _rescan(
    ctx: ReviewContext,
    findings: Sequence[Finding],
    tree: PatchedTree,
    finding: Finding,
    config: ScanConfig,
) -> Outcome:
    limit = _max_file_bytes(ctx)
    entries = classify_changed(ctx)
    targets = {
        scanner: targets_for(scanner, entries, side=Side.HEAD, max_file_bytes=limit)
        for scanner in RESCAN_SCANNERS
    }
    path = finding.file
    python = any(e.change.path == path and e.is_python for e in entries)
    scanned = [Scanner.GITLEAKS, *((Scanner.SEMGREP, Scanner.BANDIT) if python else ())]
    if path is None or any(path not in {t.path for t in targets[s]} for s in scanned):
        return _refused(PatchDetail.FILE_NOT_SCANNED_AT_HEAD)
    runs = run_scanners(
        RESCAN_SCANNERS,
        tree.root,
        targets,
        side=Side.HEAD,
        config=config,
        artifact_dir=tree.dirs.out / ARTIFACTS,
        default_branch_dir=ctx.default_branch_dir,
        max_file_bytes=limit,
    )
    statuses = {run.status for run in runs.values()}
    if RunStatus.TOOL_TIMEOUT in statuses:
        return _refused(PatchDetail.TOOL_TIMEOUT)
    if statuses != {RunStatus.OK}:
        return _refused(PatchDetail.TOOL_ERROR)
    tools = {scanner.value for scanner in RESCAN_SCANNERS}
    before = Counter(
        f.fingerprint for f in findings if f.kind is FindingKind.SCANNER_FINDING and f.tool in tools
    )
    after = Counter(result.fingerprint for run in runs.values() for result in run.results)
    if after - before:
        return _refused(PatchDetail.NEW_FINDING)
    return _PASSED
