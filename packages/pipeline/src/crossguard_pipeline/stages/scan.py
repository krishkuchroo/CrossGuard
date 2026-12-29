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

from ..analysis.imports import build_import_graph
from ..analysis.linediff import LineChanges, line_changes
from ..analysis.pysource import (
    Scope,
    ScopeRef,
    enclosing_scope,
    in_scope,
    parse_module,
    scope_spans,
)
from ..scanning.binding import bind_to_head
from ..scanning.differential import mark_novelty
from ..scanning.execute import OVER_SIZE_CAP, run_scanner
from ..scanning.findings import PendingFinding, build_findings, policy_pending, severity_for
from ..scanning.fs import PathKind, UnsafePathError, read_regular, validate_repo_path
from ..scanning.handover import named_like_archive
from ..scanning.ledger import (
    base_failure,
    build_ledger,
    gitleaks_allowlist_gaps,
    is_python_entry,
    osv_analysed,
    python_evidence,
)
from ..scanning.model import (
    TOOL_PINS,
    RawResult,
    RunStatus,
    ScanConfig,
    Scanner,
    ScannerRun,
    Side,
    ToolRun,
    gitleaks_allowlisted,
)
from ..scanning.suppressions import DEFAULT_READ_LIMIT, suppression_pending
from ..scanning.targets import ChangedEntry, classify_changed, deleted_targets, targets_for
from ..types import ChangedFile, ReviewContext, ScanResult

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
    deleted = None
    deleted_files = deleted_targets(entries) if scanner is Scanner.GITLEAKS else ()
    if deleted_files:
        deleted = run_scanner(
            scanner,
            ctx.merge_base_dir,
            deleted_files,
            side=Side.BASE,
            config=config,
            artifact_dir=artifact_dir,
            default_branch_dir=ctx.default_branch_dir,
            max_file_bytes=max_bytes,
        )
    return ScannerRun(
        scanner=scanner, head=head, base=base, cap_skipped=cap_skipped, deleted=deleted
    )


def _on_production(ctx: ReviewContext, path: str) -> bool:
    """On a production surface: no manifest, a path that cannot be classified,
    or ``surface_for`` says production."""
    if ctx.manifest is None or not validate_repo_path(path):
        return True
    try:
        return ctx.manifest.surface_for(path) is SurfaceClass.PRODUCTION
    except ValueError:
        return True


class _Production:
    """``on_production`` for severity (D-26, D-27): on a production surface, or
    reached by import from a production module of the head checkout.

    The import closure is built once, and only when some finding sits on a
    non-production surface. If it cannot be built, every path counts as
    production (the higher severity).
    """

    def __init__(self, ctx: ReviewContext) -> None:
        self._ctx = ctx
        self._closure: frozenset[str] | None = None
        self._failed = False

    def _build(self) -> frozenset[str]:
        head = self._ctx.head_dir
        if head is None:
            return frozenset()
        graph = build_import_graph(head, max_bytes=_max_file_bytes(self._ctx))
        return graph.production_closure(lambda p: _on_production(self._ctx, p))

    def __call__(self, path: str) -> bool:
        if _on_production(self._ctx, path):
            return True
        if self._closure is None and not self._failed:
            try:
                self._closure = self._build()
            except Exception:
                self._failed = True
        if self._failed or self._closure is None:
            return True
        return path in self._closure


class _Differential:
    """The two predicates ``mark_novelty`` takes (D-36), per changed file.

    Changed lines come from the head and merge-base bytes of the file
    (``previous_path`` for a rename), compared by ``line_changes``; the pull
    request's own patch is never read. A file with no merge-base version
    (added, missing there, unreadable, over the read limit) counts as changed
    throughout, so every finding in it is new. Results without lines (sca)
    are on no changed line and touch no scope; they are new only by count.
    """

    def __init__(self, ctx: ReviewContext, entries: Sequence[ChangedEntry]) -> None:
        self._ctx = ctx
        self._entries = {e.change.path: e for e in entries if e.valid}
        self._files: dict[str, tuple[LineChanges, tuple[Scope, ...] | None]] = {}
        self._touched: dict[tuple[str, ScopeRef], bool] = {}

    def _read(self, root: Path | None, rel: str | None) -> bytes | None:
        if root is None or rel is None:
            return None
        try:
            return read_regular(root, rel, max_bytes=DEFAULT_READ_LIMIT)
        except (UnsafePathError, OSError):
            return None

    def _file(self, path: str) -> tuple[LineChanges, tuple[Scope, ...] | None]:
        cached = self._files.get(path)
        if cached is not None:
            return cached
        entry = self._entries.get(path)
        head = self._read(self._ctx.head_dir, path)
        everything = LineChanges(frozenset(), frozenset(), whole_file=True)
        result: tuple[LineChanges, tuple[Scope, ...] | None] = (everything, None)
        if entry is not None and head is not None:
            change = entry.change
            base_rel: str | None = None
            if change.status == "modified":
                base_rel = change.path
            elif change.status == "renamed":
                base_rel = change.previous_path or change.path
            base = self._read(self._ctx.merge_base_dir, base_rel)
            changes = line_changes(base, head, python=entry.is_python)
            spans: tuple[Scope, ...] | None = None
            if entry.is_python:
                tree = parse_module(head)
                spans = None if tree is None else scope_spans(tree)
            result = (changes, spans)
        self._files[path] = result
        return result

    def on_changed_line(self, raw: RawResult) -> bool:
        if raw.lines is None:
            return False
        changes, _ = self._file(raw.file)
        if changes.whole_file:
            return True
        start, end = raw.lines
        return any(n in changes.changed for n in range(start, max(start, end) + 1))

    def scope_touched(self, raw: RawResult) -> bool:
        if raw.lines is None:
            return False
        changes, spans = self._file(raw.file)
        start, end = raw.lines
        if spans is None:
            return changes.touches_range(start, max(start, end))
        ref = enclosing_scope(spans, start)
        key = (raw.file, ref)
        if key not in self._touched:
            self._touched[key] = changes.touches_any(lambda n: in_scope(spans, ref, n))
        return self._touched[key]


def _scanner_pending(
    raw: RawResult, novelty_value: Novelty, on_production: _Production
) -> PendingFinding:
    severity, cwe = severity_for(
        raw.finding_class,
        raw.cwes,
        raw.tool_rating,
        on_production=on_production(raw.file),
        tool_rule=(raw.scanner.value, raw.rule_id),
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


def _secret_coverage(runs: Sequence[ScannerRun]) -> list[PendingFinding]:
    """A blocking unscannable_content finding for each target at the head that
    Gitleaks was not handed: a real archive, whose content it cannot read
    here, or a copy that could not be written. The rule id is the reason. A path
    of its default allowlist has none, that gap is stated in the ledger."""
    refused = {
        item.path: item.reason
        for run in runs
        if run.scanner is Scanner.GITLEAKS and run.head is not None
        for item in run.head.evidence
        if not item.analysed
    }
    return [
        policy_pending(FindingKind.UNSCANNABLE_CONTENT, tool=STAGE_TOOL, rule_id=reason, file=path)
        for path, reason in refused.items()
    ]


def _python_coverage(
    entries: Sequence[ChangedEntry], runs: Sequence[ScannerRun]
) -> list[PendingFinding]:
    """Blocking file_not_analysed findings for changed Python files (D-31, D-32).

    A file over the size cap is one finding, ``tool="crossguard"``, rule
    ``over-size-cap``, shared by Semgrep and Bandit. Any other missing
    evidence is one finding per tool, ``tool`` the tool and ``rule_id`` the
    evidence code. A tool whose head run failed adds none: its tool_error or
    tool_timeout finding already blocks.
    """
    pending: list[PendingFinding] = []
    for entry in entries:
        if not is_python_entry(entry):
            continue
        path = entry.change.path
        evidence = python_evidence(path, runs)
        if any(e.reason == OVER_SIZE_CAP for e in evidence):
            pending.append(
                policy_pending(
                    FindingKind.FILE_NOT_ANALYSED, tool=STAGE_TOOL, rule_id=OVER_SIZE_CAP, file=path
                )
            )
        for item in evidence:
            if item.analysed or item.run_failed or item.reason == OVER_SIZE_CAP:
                continue
            pending.append(
                policy_pending(
                    FindingKind.FILE_NOT_ANALYSED,
                    tool=item.scanner.value,
                    rule_id=item.reason,
                    file=path,
                )
            )
    return pending


def _sast_gaps(
    ctx: ReviewContext, entries: Sequence[ChangedEntry], runs: Sequence[ScannerRun]
) -> list[str]:
    """Changed regular non-Python files on a production surface, in changed-file
    order, leaving out dependency files OSV-Scanner analysed (D-34)."""
    analysed = osv_analysed(runs)
    return [
        entry.change.path
        for entry in entries
        if entry.valid
        and entry.change.status != "removed"
        and entry.head_kind is PathKind.REGULAR
        and not entry.is_python
        and entry.change.path not in analysed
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


def _base_secret_files(
    changed: Sequence[ChangedFile], runs: Sequence[ScannerRun]
) -> tuple[str, ...] | None:
    """The changed files whose merge-base version may not be shown to anyone:
    Gitleaks found a secret in it, was not given it, did not read it or passes
    over its path, or it is an archive. ``None`` when its merge-base run is missing
    or did not finish. When the run over the deleted files did not finish, they
    count as not read.

    A file whose name Gitleaks would have passed over (``named_like_archive``) is
    held back although its copy was read: an entry of the default branch that
    allows its path silences a secret in it, and the text would go to a model.

    Anchor: the bytes are the merge base's and the rules are the scanner's
    and the default branch's; the pull request writes none of them. A secret
    that the pull request removes is in no finding, because findings are of
    the head.
    """
    run = next((run for run in runs if run.scanner is Scanner.GITLEAKS), None)
    if run is None or run.head is None or base_failure(run):
        return None
    done = [r for r in (run.base, run.deleted) if r is not None and r.status is RunStatus.OK]
    read = {path for r in done for path in r.targets}
    unsafe = {change.path for change in changed} - read
    unsafe.update(p for p in read if gitleaks_allowlisted(p) or named_like_archive(p))
    unsafe.update(item.path for r in done for item in r.evidence if not item.analysed)
    unsafe.update(result.file for r in done for result in r.results)
    return tuple(sorted(unsafe))


def assemble_scan(
    ctx: ReviewContext, runs: Sequence[ScannerRun], *, config: ScanConfig | None = None
) -> ScanResult:
    """Findings, ledger and SARIF references from the per-scanner runs.

    A head run that failed is one tool_error or tool_timeout finding; a
    merge-base run that failed or was unavailable is none, and every head
    result of that scanner is then new. With ``enforce_pins``, a head run
    whose tool reported a version other than its pin, or none, is one
    tool_error ``version-mismatch`` and its results stay. Changed paths that
    no scanner can cover are findings of their own (``_entry_findings``), and
    so is every changed Python file without positive evidence from Semgrep
    and from Bandit (``_python_coverage``), and every suppression the pull
    request adds (``suppression_pending``). Novelty follows D-36: extra
    occurrences by fingerprint count, chosen from changed lines first, and
    any result whose enclosing scope the diff touches, are new; the rest are
    pre_existing. Both kinds stay in ``findings`` (D-37).

    The ids of the coverage and suppression findings are bound to the head
    content they are about by ``scanning.binding.bind_to_head``, so an approval
    or waiver of one stops counting when that content changes. Scanner results
    keep their fingerprints.
    """
    config = config or ScanConfig()
    entries = classify_changed(ctx)
    pending: list[PendingFinding] = _entry_findings(ctx, entries)
    pending.extend(_secret_coverage(runs))
    pending.extend(_python_coverage(entries, runs))
    if ctx.head_dir is not None:
        pending.extend(
            suppression_pending(entries, head_dir=ctx.head_dir, merge_base_dir=ctx.merge_base_dir)
        )
    on_production = _Production(ctx)
    differential = _Differential(ctx, entries)
    sarif_refs: set[str] = set()
    for run in runs:
        head, base = run.head, run.base
        for side_run in (head, base, run.deleted):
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
        novelty = mark_novelty(
            head.results,
            base_results,
            on_changed_line=differential.on_changed_line,
            scope_touched=differential.scope_touched,
        )
        pending.extend(
            _scanner_pending(raw, mark, on_production)
            for raw, mark in zip(head.results, novelty, strict=True)
        )
    sast_gaps = _sast_gaps(ctx, entries, runs)
    bound = bind_to_head(pending, head_dir=ctx.head_dir, head_sha=ctx.pr.head_sha)
    return ScanResult(
        findings=build_findings(bound),
        coverage=build_ledger(
            entries, runs, head_checkout=ctx.head_dir is not None, sast_gaps=sast_gaps
        ),
        sarif_refs=tuple(sorted(sarif_refs)),
        files_not_analysed=_files_not_analysed(entries, sast_gaps, gitleaks_allowlist_gaps(runs)),
        base_secret_files=_base_secret_files(ctx.changed_files, runs),
    )
