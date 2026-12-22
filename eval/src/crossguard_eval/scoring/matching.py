"""Which findings of a record count at a level, and which of them match what is expected.

Everything here is decided by enums, ids, paths, line numbers and CWE ids. No text that a scanner, a
model or a scanned file wrote is read.
"""

from __future__ import annotations

from typing import Final

from crossguard_contracts import (
    Disposition,
    Finding,
    FindingSource,
    LineRange,
    Novelty,
    Resolution,
    ResolutionReason,
    RunRecord,
)

from .families import CweFamilies
from .rows import Level
from .verdicts import first_verdicts

LINE_TOLERANCE: Final = 3


def _dismissed(finding: Finding) -> bool:
    return (
        finding.resolution is Resolution.OK
        and finding.resolution_reason is ResolutionReason.DISMISSED
    )


def findings_at(record: RunRecord, level: Level) -> list[Finding]:
    """The findings that count at a level, in the order of the record.

    Whether the system has the level at all is not decided here.
    """
    match level:
        case Level.RAW:
            return [each for each in record.findings if each.source is FindingSource.SCANNER]
        case Level.DISPOSITION:
            verdicts = first_verdicts(record)
            return [
                each
                for each in record.findings
                if verdicts.get(each.finding_id) is not Disposition.FALSE_POSITIVE
            ]
        case Level.GATE:
            return [each for each in record.findings if not _dismissed(each)]


def let_through(record: RunRecord) -> list[Finding]:
    """The findings that the gate passed for another reason than a dismissal.

    For example because of their path or a waiver. They still count at the gate: otherwise a list
    of paths would look like good triage.
    """
    return [
        each
        for each in record.findings
        if each.resolution is Resolution.OK and not _dismissed(each)
    ]


def same_weakness(finding: Finding, cwe: str, file: str, families: CweFamilies) -> bool:
    """Whether a finding is new, in this file, and of the same family as this CWE."""
    return (
        # An old finding says nothing about the change.
        finding.novelty is Novelty.NEW
        and finding.file == file
        and finding.cwe is not None
        and families.alike(finding.cwe, cwe)
    )


def at_place(finding: Finding, lines: LineRange) -> bool:
    """Whether the lines of a finding overlap these, widened by the tolerance on both sides."""
    return (
        finding.lines is not None
        and finding.lines.start <= lines.end + LINE_TOLERANCE
        and finding.lines.end >= lines.start - LINE_TOLERANCE
    )
