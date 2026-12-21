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
from dataclasses import dataclass
from pathlib import Path

from crossguard_contracts import FindingClass

from .findings import digest_bytes, fingerprint
from .fs import RunDirs, copy_targets, make_run_dirs, remove_run_dirs, store_artifact
from .gitleaks import (
    SUCCESS_EXIT_CODES,
    gitleaks_calls,
    gitleaks_region,
    gitleaks_version,
    parse_gitleaks,
    prepare_gitleaks_trusted,
)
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
from .runner import RunResult

TREE_PREFIX = "tree/"
GITLEAKS_CWE = "CWE-798"
GITLEAKS_RATING = "warning"
"""Gitleaks SARIF has no ``level``; SARIF's default is ``warning``."""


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


class _RunFailure(Exception):
    """Ends a run with a status and a code-written reason."""

    def __init__(self, status: RunStatus, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


def _check_result(result: RunResult, success: frozenset[int]) -> None:
    if result.not_found:
        raise _RunFailure(RunStatus.TOOL_ERROR, "binary-not-found")
    if result.timed_out:
        raise _RunFailure(RunStatus.TOOL_TIMEOUT, "timeout")
    if result.exit_code is None or result.exit_code not in success:
        raise _RunFailure(RunStatus.TOOL_ERROR, "exit-code")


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
    config_path, ignore_dir = prepare_gitleaks_trusted(dirs, req.default_branch_dir)
    version = gitleaks_version(req.config.runner, dirs, req.config.timeout_s)
    sarif_refs: list[str] = []
    results: list[RawResult] = []
    allowed = {t.path for t in req.targets}
    try:
        for call in gitleaks_calls(
            dirs,
            side=req.side,
            config_path=config_path,
            ignore_dir=ignore_dir,
            timeout_s=req.config.timeout_s,
        ):
            outcome = req.config.runner(call)
            _check_result(outcome, SUCCESS_EXIT_CODES)
            raw = _read_output(call.outputs["sarif"])
            sarif_ref = store_artifact(req.artifact_dir, raw, ".sarif.json")
            sarif_refs.append(sarif_ref)
            try:
                parsed = parse_gitleaks(raw.decode("utf-8"))
            except (AdapterError, UnicodeDecodeError):
                raise _RunFailure(RunStatus.TOOL_ERROR, "unparsable-output") from None
            if parsed.rule_count == 0:
                raise _RunFailure(RunStatus.TOOL_ERROR, "no-rules-loaded")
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
                end_line = max(item.end_line, item.start_line)
                results.append(
                    RawResult(
                        scanner=Scanner.GITLEAKS,
                        rule_id=item.rule_id,
                        finding_class=FindingClass.SECRET,
                        file=path,
                        lines=(item.start_line, end_line),
                        column=item.start_column,
                        cwes=(GITLEAKS_CWE,),
                        tool_rating=GITLEAKS_RATING,
                        fingerprint=fingerprint(
                            Scanner.GITLEAKS.value, item.rule_id, path, digest_bytes(region)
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


_ADAPTERS: dict[Scanner, Callable[[_Request], ToolRun]] = {
    Scanner.GITLEAKS: _run_gitleaks,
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
    analysed, with the refusal reason.
    """
    del max_file_bytes  # Gitleaks targets are not capped; the Python scanners use it.
    dirs: RunDirs | None = None
    try:
        dirs = make_run_dirs(f"crossguard-{scanner}-{side}-")
        copied, refused = copy_targets(source_root, targets, dirs.tree, max_bytes=None)
        evidence = tuple(
            FileEvidence(path=path, analysed=False, reason=reason)
            for path, reason in sorted(refused.items())
        )
        adapter = _ADAPTERS.get(scanner)
        if adapter is None:
            return _failed(scanner, side, copied, RunStatus.TOOL_ERROR, "internal-error")
        if not copied:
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
            scanner, dirs, copied, evidence, side, config, artifact_dir, default_branch_dir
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
