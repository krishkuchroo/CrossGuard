"""``rescan``: the scanners on the patched tree, compared with the head scan
(D-15)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from typing import Final

from crossguard_contracts import Finding, FindingKind, SizeLimits

from ..scanning.execute import run_scanners
from ..scanning.fs import read_regular
from ..scanning.ledger import python_evidence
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
from ..scanning.targets import classify_changed, targets_for
from ..types import ReviewContext
from .outcome import Outcome, PatchDetail
from .place import map_lines
from .tree import PatchedTree

RESCAN_SCANNERS: Final = (Scanner.GITLEAKS, Scanner.SEMGREP, Scanner.BANDIT)
"""OSV-Scanner is left out: a patch cannot touch a dependency file (D-13), so
its result cannot differ from the head scan's, and this function then needs
no network."""
PYTHON_SCANNERS: Final = (Scanner.SEMGREP, Scanner.BANDIT)
ARTIFACTS: Final = "rescan"

_PASSED = Outcome(True)


def _refused(detail: PatchDetail) -> Outcome:
    return Outcome(False, detail.value)


def _max_file_bytes(ctx: ReviewContext) -> int:
    if ctx.manifest is not None:
        return ctx.manifest.gate.limits.max_file_bytes
    return SizeLimits().max_file_bytes


def _pinned(scanner: Scanner, version: str | None) -> bool:
    """Whether a tool reported the version this package pins, as the scan
    stage reads it: a leading ``v`` does not count."""
    if version is None:
        return False
    return version.strip().removeprefix("v") == TOOL_PINS[scanner.value]


def _analysed(path: str, python: bool, runs: dict[Scanner, ToolRun]) -> bool:
    """Whether every scanner that has to read the patched file gave positive
    evidence for it: Gitleaks was handed it, and for a Python file Semgrep and
    Bandit each say they analysed it (``python_evidence``)."""
    if path not in runs[Scanner.GITLEAKS].targets:
        return False
    if not python:
        return True
    both = [ScannerRun(scanner, head=runs[scanner], base=None) for scanner in PYTHON_SCANNERS]
    return all(evidence.analysed for evidence in python_evidence(path, both))


def _overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] <= b[1] and b[0] <= a[1]


def _stand_where_the_head_had_them(
    results: Sequence[RawResult], before: Sequence[Finding], head: bytes, patched: bytes
) -> bool:
    """Whether every result in the patched file stands where a head finding
    with its fingerprint went (``map_lines``), each head finding counted once.

    A fingerprint holds the lines' text and not their place, so a reported
    call that the patch writes again elsewhere keeps its fingerprint and its
    count. By place it is a result the head scan did not have there."""
    places: list[tuple[str, tuple[int, int]]] = []
    for finding in before:
        if finding.lines is None:
            continue
        mapped = map_lines(head, patched, (finding.lines.start, finding.lines.end))
        if mapped is not None:
            places.append((finding.fingerprint, mapped))
    for result in results:
        if result.lines is None:
            return False
        at = (result.lines[0], max(result.lines))
        match = next((p for p in places if p[0] == result.fingerprint and _overlap(p[1], at)), None)
        if match is None:
            return False
        places.remove(match)
    return True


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
    tree. In this order:

    * the target finding's file is not among them: ``file-not-scanned-at-head``
      (it cannot be compared);
    * a run timed out: ``tool-timeout``; a run failed: ``tool-error``;
    * with ``config.enforce_pins``, a run that had targets reports another
      version than its pin, or none: ``version-mismatch``, as it is a blocking
      finding of the scan stage;
    * the patched file was not handed to Gitleaks, or it is a Python file and
      Semgrep or Bandit gives no positive evidence for it: ``not-analysed``;
    * a fingerprint the three runs hold more often than the run's scanner
      findings of the three tools, in any file: ``new-finding``;
    * a result in the patched file that does not stand where a head finding
      with its fingerprint went: ``new-finding``.

    Raw output of these runs can hold lines a model wrote. It is stored
    inside the patched workspace and removed with it; no reference to it is
    kept, and nothing is written to ``ctx.artifact_dir``.

    Anchors: the scanners' configuration is the image's and the default
    branch's (``ctx.default_branch_dir``), as for the head scan; nothing of
    the head checkout or of the patch configures a tool. The head counts and
    places come from findings the scan stage wrote. The patched tree is a
    workspace only this process writes.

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
    if config.enforce_pins and any(
        run.targets and not _pinned(scanner, run.version) for scanner, run in runs.items()
    ):
        return _refused(PatchDetail.VERSION_MISMATCH)
    if not _analysed(path, python, runs):
        return _refused(PatchDetail.NOT_ANALYSED)
    tools = {scanner.value for scanner in RESCAN_SCANNERS}
    scanned_before = [
        f for f in findings if f.kind is FindingKind.SCANNER_FINDING and f.tool in tools
    ]
    results = [result for run in runs.values() for result in run.results]
    before = Counter(f.fingerprint for f in scanned_before)
    after = Counter(result.fingerprint for result in results)
    if after - before:
        return _refused(PatchDetail.NEW_FINDING)
    if ctx.head_dir is None:
        return _refused(PatchDetail.FILE_NOT_SCANNED_AT_HEAD)
    if not _stand_where_the_head_had_them(
        [result for result in results if result.file == path],
        [f for f in scanned_before if f.file == path],
        read_regular(ctx.head_dir, path),
        read_regular(tree.root, path),
    ):
        return _refused(PatchDetail.NEW_FINDING)
    return _PASSED
