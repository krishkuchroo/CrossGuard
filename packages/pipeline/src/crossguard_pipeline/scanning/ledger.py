"""The coverage ledger: one entry per changed file (spec 5.2 step 2).

``scanned_by`` lists a scanner only when its head run finished and the file
was among the targets it was given. A file that Gitleaks' default path
allowlist hides is listed under ``skipped_by`` instead, with a note: a stated
gap, not coverage. Notes are written by this package and never quote tool
output.
"""

from __future__ import annotations

from collections.abc import Sequence

from ..types import CoverageEntry
from .model import RunStatus, Scanner, ScannerRun, gitleaks_allowlisted
from .targets import ChangedEntry

REMOVED_NOTE = "removed; nothing to scan"
GITLEAKS_ALLOWLIST_NOTE = "gitleaks default allowlist covers this path; not secret-scanned"


def gitleaks_allowlist_gaps(runs: Sequence[ScannerRun]) -> tuple[str, ...]:
    """Head targets of Gitleaks that its default path allowlist hides, sorted."""
    paths: set[str] = set()
    for run in runs:
        if run.scanner is Scanner.GITLEAKS and run.head is not None:
            paths.update(p for p in run.head.targets if gitleaks_allowlisted(p))
    return tuple(sorted(paths))


def build_ledger(
    entries: Sequence[ChangedEntry], runs: Sequence[ScannerRun]
) -> tuple[CoverageEntry, ...]:
    ledger: list[CoverageEntry] = []
    for entry in entries:
        path = entry.change.path
        if entry.change.status == "removed":
            ledger.append(CoverageEntry(file=path, scanned_by=(), note=REMOVED_NOTE))
            continue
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
        ledger.append(
            CoverageEntry(
                file=path,
                scanned_by=tuple(scanned),
                skipped_by=tuple(skipped),
                note="; ".join(notes),
            )
        )
    return tuple(ledger)
