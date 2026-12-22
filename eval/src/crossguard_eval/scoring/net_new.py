"""Which findings only the model has. What a scanner reports at the same place is not net-new."""

from __future__ import annotations

from crossguard_contracts import Finding, FindingKind, FindingSource, LineRange, RunRecord

from .families import CweFamilies
from .matching import at_place


def of_family_at(
    finding: Finding, file: str, lines: LineRange, cwe: str, families: CweFamilies
) -> bool:
    """Whether a finding is of the family of this CWE at this place, new or not.

    Unlike ``same_weakness`` it does not ask for a new finding: a weakness that a scanner reports as
    an old one was not found by the model alone either.
    """
    return (
        finding.file == file
        and finding.cwe is not None
        and families.alike(finding.cwe, cwe)
        and at_place(finding, lines)
    )


def net_new_findings(record: RunRecord, families: CweFamilies) -> list[Finding]:
    """The findings of the model that match no scanner finding, in the order of the record."""
    scanners = [each for each in record.findings if each.source is FindingSource.SCANNER]

    def known(finding: Finding) -> bool:
        file, lines, cwe = finding.file, finding.lines, finding.cwe
        if file is None or lines is None or cwe is None:
            return False
        return any(of_family_at(each, file, lines, cwe, families) for each in scanners)

    return [
        each for each in record.findings if each.kind is FindingKind.LLM_NET_NEW and not known(each)
    ]
