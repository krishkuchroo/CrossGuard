"""The coverage ledger: one entry per changed file (spec 5.2 step 2).

For Gitleaks (and any scanner without per-file evidence) ``scanned_by`` lists
it when its head run finished and the file was among the targets it was
given. A file that Gitleaks' default path allowlist hides is listed under
``skipped_by`` instead, with a note: a stated gap, not coverage.

OSV-Scanner is listed under ``scanned_by`` only for a dependency file its
JSON output names as a scanned source; a target it does not name is listed
under ``skipped_by``. A dependency-looking file OSV-Scanner does not
recognise (``constraints.txt``, ``pyproject.toml`` ...) gets a note saying so.

A changed Python file is covered by Semgrep or Bandit only with positive
evidence from that tool's own output (D-31, ``python_evidence``); anything
else lists the tool under ``skipped_by`` with the reason code. Notes are
written by this package and never quote tool output; a tool's skip reason is
appended only when it is a bare lower-case word.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass

from ..types import CoverageEntry
from .execute import OVER_SIZE_CAP, PYTHON_SCANNERS
from .fs import PathKind
from .model import RunStatus, Scanner, ScannerRun, Side, gitleaks_allowlisted
from .osv import looks_like_dependency_file
from .targets import ChangedEntry

REMOVED_NOTE = "removed; nothing to scan"
GITLEAKS_ALLOWLIST_NOTE = "gitleaks default allowlist covers this path; not secret-scanned"
NO_HEAD_CHECKOUT_NOTE = "no head checkout; not scanned"
INVALID_PATH_NOTE = "path is not a normalised repository-relative path"
NOT_PYTHON_NOTE = "not analysed by a SAST tool (not Python)"
NOTEBOOK_NOTE = "notebook at the head; its cells are not analysed as code"
DEPENDENCY_LIKE_NOTE = "dependency-like file not analysed by osv-scanner"

_KIND_WORDS: dict[PathKind, str] = {
    PathKind.SYMLINK: "symlink",
    PathKind.DIRECTORY: "directory or submodule",
    PathKind.OTHER: "non-regular file",
    PathKind.MISSING: "no file",
}


def gitleaks_allowlist_gaps(
    runs: Sequence[ScannerRun], *, side: Side = Side.HEAD
) -> tuple[str, ...]:
    """Targets of Gitleaks on ``side`` that its default path allowlist hides, sorted."""
    paths: set[str] = set()
    for run in runs:
        tool_run = run.head if side is Side.HEAD else run.base
        if run.scanner is Scanner.GITLEAKS and tool_run is not None:
            paths.update(p for p in tool_run.targets if gitleaks_allowlisted(p))
    return tuple(sorted(paths))


def osv_analysed(runs: Sequence[ScannerRun]) -> frozenset[str]:
    """Changed files OSV-Scanner's head run finished on and listed as scanned."""
    paths: set[str] = set()
    for run in runs:
        head = run.head
        if run.scanner is Scanner.OSV and head is not None and head.status is RunStatus.OK:
            paths.update(e.path for e in head.evidence if e.analysed)
    return frozenset(paths)


def base_failure(run: ScannerRun) -> str:
    """Why ``run``'s merge-base side gave no usable results, or "" when it did
    or had nothing to scan (spec 5.2 step 2: its head results are then new)."""
    if run.base_unavailable:
        return run.base_unavailable
    if run.base is not None and run.base.status is not RunStatus.OK:
        return run.base.reason
    return ""


_DETAIL_RE = re.compile(r"^[a-z_]{1,64}$")
PYTHON_SCANNER_ORDER: tuple[Scanner, ...] = tuple(s for s in Scanner if s in PYTHON_SCANNERS)


def no_evidence_reason(scanner: Scanner) -> str:
    return f"{scanner.value}-no-evidence"


@dataclass(frozen=True)
class PythonEvidence:
    """What one Python scanner established about one changed Python file.

    ``analysed`` only on positive evidence. ``run_failed`` means the head run
    did not finish; its tool_error or tool_timeout finding already blocks and
    ``reason`` is the run's reason. Otherwise ``reason`` is the evidence code
    (``semgrep-skipped``, ``bandit-parse-error``, ``over-size-cap``,
    ``<tool>-no-evidence`` ...).
    """

    scanner: Scanner
    analysed: bool
    reason: str = ""
    detail: str = ""
    run_failed: bool = False


def is_python_entry(entry: ChangedEntry) -> bool:
    """A changed Python file that Semgrep and Bandit must both cover."""
    return (
        entry.valid
        and entry.change.status != "removed"
        and entry.head_kind is PathKind.REGULAR
        and entry.is_python
        and not entry.is_notebook
    )


def python_evidence(path: str, runs: Sequence[ScannerRun]) -> tuple[PythonEvidence, ...]:
    """One entry per Python scanner, in ``Scanner`` order (D-31, D-32).

    Over the size cap wins over everything, since the stage withheld the
    file whatever the tool did; then a failed head run; then the tool's own
    evidence for ``path``. A scanner with no run, or no evidence for the
    file, is ``<tool>-no-evidence``.
    """
    by_scanner = {run.scanner: run for run in runs}
    out: list[PythonEvidence] = []
    for scanner in PYTHON_SCANNER_ORDER:
        run = by_scanner.get(scanner)
        head = run.head if run is not None else None
        if head is None:
            out.append(PythonEvidence(scanner, False, no_evidence_reason(scanner)))
            continue
        items = [e for e in head.evidence if e.path == path]
        failed = [e for e in items if not e.analysed]
        if any(e.reason == OVER_SIZE_CAP for e in failed):
            out.append(PythonEvidence(scanner, False, OVER_SIZE_CAP))
        elif head.status is not RunStatus.OK:
            out.append(PythonEvidence(scanner, False, head.reason, run_failed=True))
        elif not items:
            out.append(PythonEvidence(scanner, False, no_evidence_reason(scanner)))
        elif failed:
            out.append(PythonEvidence(scanner, False, failed[0].reason, failed[0].detail))
        else:
            out.append(PythonEvidence(scanner, True))
    return tuple(out)


def _python_notes(
    path: str, runs: Sequence[ScannerRun], scanned: list[str], skipped: list[str], notes: list[str]
) -> None:
    for evidence in python_evidence(path, runs):
        name = evidence.scanner.value
        if evidence.analysed:
            scanned.append(name)
            continue
        skipped.append(name)
        if evidence.run_failed:
            notes.append(f"{name} run failed ({evidence.reason})")
            continue
        note = f"{name} did not analyse this file: {evidence.reason}"
        if evidence.detail and _DETAIL_RE.match(evidence.detail):
            note += f" ({evidence.detail})"
        notes.append(note)


def _scanner_notes(
    entry: ChangedEntry, runs: Sequence[ScannerRun]
) -> tuple[list[str], list[str], list[str]]:
    path = entry.change.path
    scanned: list[str] = []
    skipped: list[str] = []
    notes: list[str] = []
    for run in runs:
        head = run.head
        if head is None or run.scanner in PYTHON_SCANNERS:
            continue
        name = run.scanner.value
        refused = {e.path: e.reason for e in head.evidence if not e.analysed}
        if path in refused:
            skipped.append(name)
            notes.append(f"{name} did not analyse this file: {refused[path]}")
        elif path in head.targets:
            if run.scanner is Scanner.GITLEAKS and gitleaks_allowlisted(path):
                skipped.append(name)
                notes.append(GITLEAKS_ALLOWLIST_NOTE)
            elif head.status is RunStatus.OK:
                scanned.append(name)
            else:
                skipped.append(name)
                notes.append(f"{name} run failed: {head.reason}")
    if is_python_entry(entry):
        _python_notes(path, runs, scanned, skipped, notes)
    for run in runs:
        reason = base_failure(run)
        if reason and run.head is not None and path in run.head.targets:
            notes.append(
                f"{run.scanner.value} merge-base scan unavailable ({reason}); "
                "its head findings are marked new"
            )
    return scanned, skipped, notes


def build_ledger(
    entries: Sequence[ChangedEntry],
    runs: Sequence[ScannerRun],
    *,
    head_checkout: bool = True,
    sast_gaps: Collection[str] = (),
) -> tuple[CoverageEntry, ...]:
    """Exactly one entry per changed file, in the order of ``entries``.

    ``head_checkout`` False means there was no head checkout, so nothing was
    scanned. ``sast_gaps`` are changed non-Python files on a production
    surface; their entries say no SAST tool analysed them.
    """
    ledger: list[CoverageEntry] = []
    for entry in entries:
        path = entry.change.path
        if not entry.valid:
            ledger.append(CoverageEntry(file=path, scanned_by=(), note=INVALID_PATH_NOTE))
            continue
        if entry.change.status == "removed":
            ledger.append(CoverageEntry(file=path, scanned_by=(), note=REMOVED_NOTE))
            continue
        if not head_checkout or entry.head_kind is None:
            ledger.append(CoverageEntry(file=path, scanned_by=(), note=NO_HEAD_CHECKOUT_NOTE))
            continue
        if entry.head_kind is not PathKind.REGULAR:
            note = f"{_KIND_WORDS[entry.head_kind]} at the head; not scanned"
            ledger.append(CoverageEntry(file=path, scanned_by=(), note=note))
            continue
        scanned, skipped, notes = _scanner_notes(entry, runs)
        if entry.is_notebook:
            notes.append(NOTEBOOK_NOTE)
        if looks_like_dependency_file(path):
            notes.append(DEPENDENCY_LIKE_NOTE)
        if path in sast_gaps:
            notes.append(NOT_PYTHON_NOTE)
        ledger.append(
            CoverageEntry(
                file=path,
                scanned_by=tuple(scanned),
                skipped_by=tuple(skipped),
                note="; ".join(notes),
            )
        )
    return tuple(ledger)
