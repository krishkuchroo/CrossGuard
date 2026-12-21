"""The coverage ledger: one entry per changed file (spec 5.2 step 2).

``scanned_by`` lists a scanner only when its head run finished and the file
was among the targets it was given. Notes are written by this package and
never quote tool output.
"""

from __future__ import annotations

from collections.abc import Sequence

from ..types import CoverageEntry
from .model import RunStatus, ScannerRun
from .targets import ChangedEntry

REMOVED_NOTE = "removed; nothing to scan"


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
                if head.status is RunStatus.OK:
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
