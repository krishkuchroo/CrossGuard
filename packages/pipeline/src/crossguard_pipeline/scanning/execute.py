"""Run scanners over a set of files of one tree.

``run_scanner`` is independent of ``ReviewContext``: it copies the given
targets of ``source_root`` into a private workspace, runs the tool through
``ScanConfig.runner``, stores its raw output in ``artifact_dir`` and returns a
``ToolRun``. It never raises; every failure is a status and a code-written
reason. The scan stage uses it for the head and merge-base checkouts, and a
later stage can use it on a patched tree.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from crossguard_contracts import FindingClass, ScaAdvisory

from ..analysis.pysource import Scope, enclosing_function, parse_module, scope_spans, split_lines
from . import bandit, gitleaks, osv, semgrep
from .bandit import bandit_calls, bandit_skips, parse_bandit
from .findings import digest_bytes, digest_text, fingerprint, snippet_digest
from .fs import RunDirs, copy_targets, make_run_dirs, remove_run_dirs, store_artifact
from .gitleaks import (
    gitleaks_calls,
    gitleaks_region,
    gitleaks_version,
    parse_gitleaks,
    prepare_gitleaks_trusted,
)
from .handover import Copy, hand_over
from .model import (
    AdapterError,
    FileEvidence,
    RawResult,
    RunStatus,
    ScanConfig,
    Scanner,
    Side,
    Target,
    ToolRun,
)
from .osv import osv_calls, parse_osv, prepare_osv_config
from .runner import RunResult
from .semgrep import parse_semgrep, prepare_semgrep_rules, semgrep_calls

TREE_PREFIX = "tree/"
GITLEAKS_CWE = "CWE-798"
GITLEAKS_RATING = "warning"
"""Gitleaks SARIF has no ``level``; SARIF's default is ``warning``."""
OVER_SIZE_CAP = "over-size-cap"
EXIT_CODE_WITHOUT_RESULTS = "exit-code-without-results"
"""A tool's exit code said results exist and its output held none."""
"""Evidence reason for a Python file over ``max_file_bytes``: never handed to the tool (D-32)."""
PYTHON_SCANNERS = frozenset({Scanner.SEMGREP, Scanner.BANDIT})
OSV_NO_EVIDENCE = "osv-scanner-no-evidence"
"""Evidence reason for a target the OSV JSON does not list as a scanned source."""


@dataclass(frozen=True)
class _Request:
    scanner: Scanner
    dirs: RunDirs
    targets: tuple[Target, ...]
    refused: tuple[FileEvidence, ...]
    side: Side
    config: ScanConfig
    artifact_dir: Path
    default_branch_dir: Path | None
    max_file_bytes: int
    copies: Mapping[str, Copy] = field(default_factory=dict[str, Copy])
    """For Gitleaks, the files that have another name or more lines in the
    workspace, by their path there."""


class _RunFailure(Exception):
    """Ends a run with a status and a code-written reason."""

    def __init__(self, status: RunStatus, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


def _check_result(result: RunResult, success: frozenset[int]) -> RunResult:
    """``result`` when its exit code is one of ``success``; raises ``_RunFailure`` otherwise."""
    if result.not_found:
        raise _RunFailure(RunStatus.TOOL_ERROR, "binary-not-found")
    if result.timed_out:
        raise _RunFailure(RunStatus.TOOL_TIMEOUT, "timeout")
    if result.exit_code is None or result.exit_code not in success:
        raise _RunFailure(RunStatus.TOOL_ERROR, "exit-code")
    return result


def _require_results(result: RunResult, results_exit_code: int, parsed_count: int) -> None:
    """A run whose exit code says results exist must have parsed at least one."""
    if result.exit_code == results_exit_code and parsed_count == 0:
        raise _RunFailure(RunStatus.TOOL_ERROR, EXIT_CODE_WITHOUT_RESULTS)


def _read_output(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError:
        raise _RunFailure(RunStatus.TOOL_ERROR, "no-output") from None


def _head_path(uri: str, allowed: set[str]) -> str:
    path = uri.removeprefix("./")
    if not path.startswith(TREE_PREFIX):
        raise _RunFailure(RunStatus.TOOL_ERROR, "result-outside-targets")
    path = path[len(TREE_PREFIX) :]
    if path not in allowed:
        raise _RunFailure(RunStatus.TOOL_ERROR, "result-outside-targets")
    return path


def _run_gitleaks(req: _Request) -> ToolRun:
    dirs = req.dirs
    config_path, ignore_dir = prepare_gitleaks_trusted(dirs, req.default_branch_dir, req.copies)
    version = gitleaks_version(req.config.runner, dirs, req.config.timeout_s)
    sarif_refs: list[str] = []
    results: list[RawResult] = []
    allowed = {*(t.path for t in req.targets), *req.copies}
    try:
        for call in gitleaks_calls(
            dirs,
            side=req.side,
            config_path=config_path,
            ignore_dir=ignore_dir,
            timeout_s=req.config.timeout_s,
        ):
            outcome = _check_result(req.config.runner(call), gitleaks.SUCCESS_EXIT_CODES)
            raw = _read_output(call.outputs["sarif"])
            sarif_ref = store_artifact(req.artifact_dir, raw, ".sarif.json")
            sarif_refs.append(sarif_ref)
            try:
                parsed = parse_gitleaks(raw.decode("utf-8"))
            except (AdapterError, UnicodeDecodeError):
                raise _RunFailure(RunStatus.TOOL_ERROR, "unparsable-output") from None
            if parsed.rule_count == 0:
                raise _RunFailure(RunStatus.TOOL_ERROR, "no-rules-loaded")
            _require_results(outcome, gitleaks.RESULTS_EXIT_CODE, len(parsed.results))
            file_lines: dict[str, list[bytes]] = {}
            for item in parsed.results:
                path = _head_path(item.uri, allowed)
                if path not in file_lines:
                    copy = dirs.tree.joinpath(*path.split("/"))
                    file_lines[path] = copy.read_bytes().split(b"\n")
                lines = file_lines[path]
                region = gitleaks_region(
                    lines, item.start_line, item.start_column, item.end_line, item.end_column
                )
                if region is None:
                    start = item.start_line - 1
                    region = lines[start] if 0 <= start < len(lines) else b""
                copy = req.copies.get(path, Copy(path, 0))
                first = max(1, item.start_line - copy.shift)
                last = max(first, item.end_line - copy.shift)
                results.append(
                    RawResult(
                        scanner=Scanner.GITLEAKS,
                        rule_id=item.rule_id,
                        finding_class=FindingClass.SECRET,
                        file=copy.path,
                        lines=(first, last),
                        # Gitleaks counts the columns of its first line from one less.
                        column=item.start_column - (copy.shift > 0 and first == 1),
                        cwes=(GITLEAKS_CWE,),
                        tool_rating=GITLEAKS_RATING,
                        fingerprint=fingerprint(
                            Scanner.GITLEAKS.value, item.rule_id, copy.path, digest_bytes(region)
                        ),
                        sarif_ref=f"{sarif_ref}#/runs/0/results/{item.index}",
                    )
                )
    except _RunFailure as failure:
        return _failed(
            req.scanner,
            req.side,
            req.targets,
            failure.status,
            failure.reason,
            version=version,
            evidence=req.refused,
            sarif_refs=tuple(sarif_refs),
        )
    return ToolRun(
        scanner=req.scanner,
        side=req.side,
        status=RunStatus.OK,
        reason="",
        version=version,
        targets=tuple(t.path for t in req.targets),
        results=tuple(results),
        evidence=req.refused,
        sarif_refs=tuple(sarif_refs),
    )


@dataclass
class _PythonSources:
    """Lines and scope spans of the workspace copies, read once per file."""

    tree: Path
    _lines: dict[str, list[bytes]] = field(default_factory=dict[str, list[bytes]])
    _spans: dict[str, tuple[Scope, ...] | None] = field(
        default_factory=dict[str, tuple[Scope, ...] | None]
    )

    def _data(self, path: str) -> bytes:
        return self.tree.joinpath(*path.split("/")).read_bytes()

    def lines(self, path: str) -> list[bytes]:
        if path not in self._lines:
            self._lines[path] = split_lines(self._data(path), python=True)
        return self._lines[path]

    def function_at(self, path: str, line: int) -> str | None:
        if path not in self._spans:
            tree = parse_module(self._data(path))
            self._spans[path] = None if tree is None else scope_spans(tree)
        spans = self._spans[path]
        return None if spans is None else enclosing_function(spans, line)


def _sast_result(
    scanner: Scanner,
    sources: _PythonSources,
    *,
    rule_id: str,
    path: str,
    lines: tuple[int, int],
    column: int,
    cwes: tuple[str, ...],
    rating: str,
    sarif_ref: str,
) -> RawResult:
    """A SAST result on a Python file: fingerprint from the result's own lines
    of the workspace copy (D-25), enclosing function from ``ast`` (D-28)."""
    file_lines = sources.lines(path)
    start, end = lines
    snippet = file_lines[max(start, 1) - 1 : max(end, start)]
    return RawResult(
        scanner=scanner,
        rule_id=rule_id,
        finding_class=FindingClass.SAST,
        file=path,
        lines=lines,
        column=column,
        cwes=cwes,
        tool_rating=rating,
        fingerprint=fingerprint(scanner.value, rule_id, path, snippet_digest(snippet)),
        sarif_ref=sarif_ref,
        enclosing_function=sources.function_at(path, start),
    )


def _chunks(targets: Sequence[Target], size: int) -> list[tuple[Target, ...]]:
    step = max(1, size)
    return [tuple(targets[i : i + step]) for i in range(0, len(targets), step)]


def _repo_evidence(items: Iterable[FileEvidence]) -> list[FileEvidence]:
    return [
        FileEvidence(e.path.removeprefix(TREE_PREFIX), e.analysed, e.reason, e.detail)
        for e in items
    ]


def _decode(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise _RunFailure(RunStatus.TOOL_ERROR, "unparsable-output") from None


def _run_semgrep(req: _Request) -> ToolRun:
    dirs = req.dirs
    rule_dirs = prepare_semgrep_rules(dirs, req.default_branch_dir, req.config.semgrep_rule_dirs)
    sources = _PythonSources(dirs.tree)
    version: str | None = None
    sarif_refs: list[str] = []
    artifact_refs: list[str] = []
    results: list[RawResult] = []
    evidence: list[FileEvidence] = list(req.refused)
    try:
        for index, chunk in enumerate(_chunks(req.targets, req.config.max_targets_per_call)):
            names = [TREE_PREFIX + t.path for t in chunk]
            call = semgrep_calls(
                dirs,
                names,
                side=req.side,
                rule_dirs=rule_dirs,
                max_file_bytes=req.max_file_bytes,
                timeout_s=req.config.timeout_s,
                chunk=index,
            )
            _check_result(req.config.runner(call), semgrep.SUCCESS_EXIT_CODES)
            raw_json = _read_output(call.outputs["json"])
            raw_sarif = _read_output(call.outputs["sarif"])
            sarif_ref = store_artifact(req.artifact_dir, raw_sarif, ".sarif.json")
            sarif_refs.append(sarif_ref)
            artifact_refs.append(store_artifact(req.artifact_dir, raw_json, ".json"))
            try:
                parsed = parse_semgrep(_decode(raw_json), _decode(raw_sarif), targets=names)
            except AdapterError:
                raise _RunFailure(RunStatus.TOOL_ERROR, "unparsable-output") from None
            if parsed.scan_error:
                raise _RunFailure(RunStatus.TOOL_ERROR, "scan-error")
            version = version or parsed.version
            evidence.extend(_repo_evidence(parsed.evidence))
            allowed = {t.path for t in chunk}
            for item in parsed.results:
                path = _head_path(item.path, allowed)
                ref = sarif_ref
                if item.sarif_index is not None:
                    ref = f"{sarif_ref}#/runs/0/results/{item.sarif_index}"
                results.append(
                    _sast_result(
                        Scanner.SEMGREP,
                        sources,
                        rule_id=item.rule_id,
                        path=path,
                        lines=(item.start_line, item.end_line),
                        column=item.column,
                        cwes=item.cwes,
                        rating=item.rating,
                        sarif_ref=ref,
                    )
                )
    except _RunFailure as failure:
        return _failed(
            req.scanner,
            req.side,
            req.targets,
            failure.status,
            failure.reason,
            version=version,
            evidence=req.refused,
            sarif_refs=tuple(sarif_refs),
        )
    return ToolRun(
        scanner=req.scanner,
        side=req.side,
        status=RunStatus.OK,
        reason="",
        version=version,
        targets=tuple(t.path for t in req.targets),
        results=tuple(results),
        evidence=tuple(evidence),
        sarif_refs=tuple(sarif_refs),
        artifact_refs=tuple(artifact_refs),
    )


def _run_bandit(req: _Request) -> ToolRun:
    dirs = req.dirs
    skips = bandit_skips(req.default_branch_dir)
    sources = _PythonSources(dirs.tree)
    version: str | None = None
    sarif_refs: list[str] = []
    results: list[RawResult] = []
    evidence: list[FileEvidence] = list(req.refused)
    try:
        for index, chunk in enumerate(_chunks(req.targets, req.config.max_targets_per_call)):
            names = [TREE_PREFIX + t.path for t in chunk]
            call = bandit_calls(
                dirs,
                names,
                side=req.side,
                skips=skips,
                timeout_s=req.config.timeout_s,
                chunk=index,
            )
            outcome = _check_result(req.config.runner(call), bandit.SUCCESS_EXIT_CODES)
            raw = _read_output(call.outputs["sarif"])
            sarif_ref = store_artifact(req.artifact_dir, raw, ".sarif.json")
            sarif_refs.append(sarif_ref)
            try:
                parsed = parse_bandit(_decode(raw), targets=names)
            except AdapterError:
                raise _RunFailure(RunStatus.TOOL_ERROR, "unparsable-output") from None
            if parsed.scan_error:
                raise _RunFailure(RunStatus.TOOL_ERROR, "scan-error")
            _require_results(outcome, bandit.RESULTS_EXIT_CODE, len(parsed.results))
            version = version or parsed.version
            evidence.extend(_repo_evidence(parsed.evidence))
            allowed = {t.path for t in chunk}
            for item in parsed.results:
                results.append(
                    _sast_result(
                        Scanner.BANDIT,
                        sources,
                        rule_id=item.rule_id,
                        path=_head_path(item.uri, allowed),
                        lines=(item.start_line, item.end_line),
                        column=item.column,
                        cwes=item.cwes,
                        rating=item.rating,
                        sarif_ref=f"{sarif_ref}#/runs/0/results/{item.index}",
                    )
                )
    except _RunFailure as failure:
        return _failed(
            req.scanner,
            req.side,
            req.targets,
            failure.status,
            failure.reason,
            version=version,
            evidence=req.refused,
            sarif_refs=tuple(sarif_refs),
        )
    return ToolRun(
        scanner=req.scanner,
        side=req.side,
        status=RunStatus.OK,
        reason="",
        version=version,
        targets=tuple(t.path for t in req.targets),
        results=tuple(results),
        evidence=tuple(evidence),
        sarif_refs=tuple(sarif_refs),
    )


def _run_osv(req: _Request) -> ToolRun:
    """Both OSV-Scanner calls must exit 0 or 1 and write their file. Only the
    SARIF goes to ``sarif_refs``; the JSON is stored as an artifact."""
    dirs = req.dirs
    config_path = prepare_osv_config(dirs, req.default_branch_dir)
    sarif_call, json_call = osv_calls(
        dirs,
        side=req.side,
        config_path=config_path,
        timeout_s=req.config.timeout_s,
        proxy=req.config.osv_proxy,
    )
    sarif_refs: list[str] = []
    artifact_refs: list[str] = []
    results: list[RawResult] = []
    version: str | None = None
    allowed = {t.path for t in req.targets}
    try:
        sarif_outcome = _check_result(req.config.runner(sarif_call), osv.SUCCESS_EXIT_CODES)
        raw_sarif = _read_output(sarif_call.outputs["sarif"])
        sarif_ref = store_artifact(req.artifact_dir, raw_sarif, ".sarif.json")
        sarif_refs.append(sarif_ref)
        _check_result(req.config.runner(json_call), osv.SUCCESS_EXIT_CODES)
        raw_json = _read_output(json_call.outputs["json"])
        artifact_refs.append(store_artifact(req.artifact_dir, raw_json, ".json"))
        try:
            parsed = parse_osv(_decode(raw_sarif), _decode(raw_json), tree_root=dirs.tree)
        except AdapterError:
            raise _RunFailure(RunStatus.TOOL_ERROR, "unparsable-output") from None
        version = parsed.version
        if parsed.outside or any(e.path not in allowed for e in parsed.evidence):
            raise _RunFailure(RunStatus.TOOL_ERROR, "result-outside-targets")
        _require_results(sarif_outcome, osv.RESULTS_EXIT_CODE, len(parsed.results))
        for item in parsed.results:
            ref = sarif_ref
            if item.sarif_index is not None:
                ref = f"{sarif_ref}#/runs/0/results/{item.sarif_index}"
            results.append(
                RawResult(
                    scanner=Scanner.OSV,
                    rule_id=item.advisory_id,
                    finding_class=FindingClass.SCA,
                    file=item.path,
                    lines=None,
                    column=0,
                    cwes=(),
                    tool_rating=item.rating,
                    fingerprint=fingerprint(
                        Scanner.OSV.value,
                        item.advisory_id,
                        item.path,
                        digest_text(f"{item.package}@{item.version}"),
                    ),
                    sarif_ref=ref,
                    sca=ScaAdvisory(
                        package=item.package,
                        advisory_id=item.advisory_id,
                        fix_available=item.fix_available,
                    ),
                )
            )
    except _RunFailure as failure:
        return _failed(
            req.scanner,
            req.side,
            req.targets,
            failure.status,
            failure.reason,
            version=version,
            evidence=req.refused,
            sarif_refs=tuple(sarif_refs),
        )
    seen = {e.path for e in parsed.evidence}
    evidence = [
        *req.refused,
        *parsed.evidence,
        *(
            FileEvidence(path=t.path, analysed=False, reason=OSV_NO_EVIDENCE)
            for t in req.targets
            if t.path not in seen
        ),
    ]
    return ToolRun(
        scanner=req.scanner,
        side=req.side,
        status=RunStatus.OK,
        reason="",
        version=version,
        targets=tuple(t.path for t in req.targets),
        results=tuple(results),
        evidence=tuple(evidence),
        sarif_refs=tuple(sarif_refs),
        artifact_refs=tuple(artifact_refs),
    )


_ADAPTERS: dict[Scanner, Callable[[_Request], ToolRun]] = {
    Scanner.GITLEAKS: _run_gitleaks,
    Scanner.SEMGREP: _run_semgrep,
    Scanner.BANDIT: _run_bandit,
    Scanner.OSV: _run_osv,
}


def _failed(
    scanner: Scanner,
    side: Side,
    targets: Sequence[Target],
    status: RunStatus,
    reason: str,
    *,
    version: str | None = None,
    evidence: tuple[FileEvidence, ...] = (),
    sarif_refs: tuple[str, ...] = (),
) -> ToolRun:
    return ToolRun(
        scanner=scanner,
        side=side,
        status=status,
        reason=reason,
        version=version,
        targets=tuple(t.path for t in targets),
        evidence=evidence,
        sarif_refs=sarif_refs,
    )


def run_scanner(
    scanner: Scanner,
    source_root: Path,
    targets: Sequence[Target],
    *,
    side: Side,
    config: ScanConfig,
    artifact_dir: Path,
    default_branch_dir: Path | None,
    max_file_bytes: int,
) -> ToolRun:
    """Run ``scanner`` over ``targets`` of ``source_root``. Never raises.

    A target that cannot be copied (symlink, not a regular file, missing) is
    left out of ``ToolRun.targets`` and listed in ``ToolRun.evidence`` as not
    analysed, with the refusal reason. For Semgrep and Bandit a target over
    ``max_file_bytes`` is refused the same way with reason ``over-size-cap``,
    so the tool never sees it (D-32); Gitleaks targets are not capped. For
    Gitleaks a real archive is listed as not analysed as well, and a file it
    would pass over for its name or its first bytes is handed over so that it
    reads it (``handover``).
    """
    dirs: RunDirs | None = None
    try:
        dirs = make_run_dirs(f"crossguard-{scanner}-{side}-")
        cap = max_file_bytes if scanner in PYTHON_SCANNERS else None
        copied, refused = copy_targets(source_root, targets, dirs.tree, max_bytes=cap)
        copies: Mapping[str, Copy] = {}
        if scanner is Scanner.GITLEAKS:
            handed = hand_over(dirs.tree, copied)
            copied, copies = handed.targets, handed.copies
            refused.update((item.path, item.reason) for item in handed.refused)
        evidence = tuple(
            FileEvidence(
                path=path,
                analysed=False,
                reason=OVER_SIZE_CAP if reason == "too-large" else reason,
            )
            for path, reason in sorted(refused.items())
        )
        adapter = _ADAPTERS.get(scanner)
        if adapter is None:
            return _failed(scanner, side, copied, RunStatus.TOOL_ERROR, "internal-error")
        if not copied and not copies:
            return ToolRun(
                scanner=scanner,
                side=side,
                status=RunStatus.OK,
                reason="",
                version=None,
                targets=(),
                evidence=evidence,
            )
        request = _Request(
            scanner,
            dirs,
            copied,
            evidence,
            side,
            config,
            artifact_dir,
            default_branch_dir,
            max_file_bytes,
            copies,
        )
        return adapter(request)
    except Exception:
        return _failed(scanner, side, targets, RunStatus.TOOL_ERROR, "internal-error")
    finally:
        if dirs is not None:
            remove_run_dirs(dirs)


def run_scanners(
    scanners: Iterable[Scanner],
    source_root: Path,
    targets_by_scanner: Mapping[Scanner, Sequence[Target]],
    *,
    side: Side,
    config: ScanConfig,
    artifact_dir: Path,
    default_branch_dir: Path | None,
    max_file_bytes: int,
) -> dict[Scanner, ToolRun]:
    return {
        scanner: run_scanner(
            scanner,
            source_root,
            targets_by_scanner.get(scanner, ()),
            side=side,
            config=config,
            artifact_dir=artifact_dir,
            default_branch_dir=default_branch_dir,
            max_file_bytes=max_file_bytes,
        )
        for scanner in scanners
    }
