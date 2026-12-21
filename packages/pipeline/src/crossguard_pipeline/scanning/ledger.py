"""The coverage ledger: one entry per changed file (spec 5.2 step 2).

``scanned_by`` lists a scanner only when its head run finished and the file
was among the targets it was given. A file that Gitleaks' default path
allowlist hides is listed under ``skipped_by`` instead, with a note: a stated
gap, not coverage. Notes are written by this package and never quote tool
output.
"""

from __future__ import annotations

from collections.abc import Collection, Sequence

from ..types import CoverageEntry
from .fs import PathKind
from .model import RunStatus, Scanner, ScannerRun, gitleaks_allowlisted
from .targets import ChangedEntry

REMOVED_NOTE = "removed; nothing to scan"
GITLEAKS_ALLOWLIST_NOTE = "gitleaks default allowlist covers this path; not secret-scanned"
NO_HEAD_CHECKOUT_NOTE = "no head checkout; not scanned"
INVALID_PATH_NOTE = "path is not a normalised repository-relative path"
NOT_PYTHON_NOTE = "not analysed by a SAST tool (not Python)"
NOTEBOOK_NOTE = "notebook at the head; its cells are not analysed as code"

_KIND_WORDS: dict[PathKind, str] = {
    PathKind.SYMLINK: "symlink",
    PathKind.DIRECTORY: "directory or submodule",
    PathKind.OTHER: "non-regular file",
    PathKind.MISSING: "no file",
}


def gitleaks_allowlist_gaps(runs: Sequence[ScannerRun]) -> tuple[str, ...]:
    """Head targets of Gitleaks that its default path allowlist hides, sorted."""
    paths: set[str] = set()
    for run in runs:
        if run.scanner is Scanner.GITLEAKS and run.head is not None:
            paths.update(p for p in run.head.targets if gitleaks_allowlisted(p))
    return tuple(sorted(paths))


def base_failure(run: ScannerRun) -> str:
    """Why ``run``'s merge-base side gave no usable results, or "" when it did
    or had nothing to scan (spec 5.2 step 2: its head results are then new)."""
    if run.base_unavailable:
        return run.base_unavailable
    if run.base is not None and run.base.status is not RunStatus.OK:
        return run.base.reason
    return ""


def _scanner_notes(path: str, runs: Sequence[ScannerRun]) -> tuple[list[str], list[str], list[str]]:
    scanned: list[str] = []
    skipped: list[str] = []
    notes: list[str] = []
    for run in runs:
        head = run.head
        if head is None:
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
        scanned, skipped, notes = _scanner_notes(path, runs)
        if entry.is_notebook:
            notes.append(NOTEBOOK_NOTE)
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
