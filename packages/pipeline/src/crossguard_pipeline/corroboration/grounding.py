"""C1 grounding: is a verdict's citation in material that code holds (spec 5.2 step 6).

A citation is compared with three things the model did not write: what its
call was given (the envelope's ``given_material``), the finding the run holds,
and the lines of the head commit as code reads them. A comparison can only
fail the check.
"""

from __future__ import annotations

from typing import Final

from crossguard_contracts import (
    Check,
    CorroborationCheck,
    Disposition,
    Finding,
    FindingVerdict,
    LineRange,
    VerdictEnvelope,
)

from ..verifier.material import merge_ranges
from .details import GroundingDetail
from .head import HeadFiles

C1: Final = CorroborationCheck.C1_GROUNDING.value


def _given_file(envelope: VerdictEnvelope, cited_file: str) -> str | None:
    """The path as code wrote it into the envelope, when the cited one equals it."""
    for ref in envelope.given_material:
        if ref.file == cited_file:
            return ref.file
    return None


def _given_ranges(envelope: VerdictEnvelope, file: str) -> tuple[tuple[int, int], ...]:
    return merge_ranges(
        (lines.start, lines.end)
        for ref in envelope.given_material
        if ref.file == file
        for lines in ref.lines
    )


def _inside(ranges: tuple[tuple[int, int], ...], lines: LineRange) -> bool:
    """Whether every line of ``lines`` lies in one of ``ranges``."""
    return any(start <= lines.start and lines.end <= end for start, end in ranges)


def _overlap(a: LineRange, b: LineRange) -> bool:
    return a.start <= b.end and b.start <= a.end


def _quote_found(quote: str, cited_text: str) -> bool:
    return quote in cited_text


def _detail(
    verdict: FindingVerdict, finding: Finding | None, envelope: VerdictEnvelope, head: HeadFiles
) -> GroundingDetail | None:
    """The first point the citation fails, or ``None`` when it holds."""
    if finding is None or finding.file is None or finding.lines is None:
        return GroundingDetail.FINDING_NOT_HELD
    cited_file, cited_lines = verdict.cited_file, verdict.cited_lines
    if cited_file is None or cited_lines is None:
        return GroundingDetail.OUTSIDE_GIVEN_MATERIAL
    file = _given_file(envelope, cited_file)
    if file is None or not _inside(_given_ranges(envelope, file), cited_lines):
        return GroundingDetail.OUTSIDE_GIVEN_MATERIAL
    if file != finding.file or not _overlap(cited_lines, finding.lines):
        return GroundingDetail.NO_OVERLAP_WITH_FINDING
    lines = head.lines(file)
    if lines is None:
        return GroundingDetail.FILE_NOT_READABLE
    if cited_lines.end > len(lines):
        return GroundingDetail.OUTSIDE_GIVEN_MATERIAL
    cited_text = "\n".join(lines[cited_lines.start - 1 : cited_lines.end])
    quote = verdict.evidence_quote
    if quote is None or not _quote_found(quote, cited_text):
        return GroundingDetail.QUOTE_NOT_FOUND
    return None


def ground_verdict(
    verdict: FindingVerdict, finding: Finding | None, envelope: VerdictEnvelope, head: HeadFiles
) -> Check | None:
    """The ``c1`` check of one verdict; ``None`` for ``needs_human``, which makes no claim.

    ``finding`` is the scanner finding the run holds for the verdict's id, or
    ``None``. The head file is read only after the cited path was found equal
    to a file of the envelope's ``given_material``.
    """
    if verdict.disposition is Disposition.NEEDS_HUMAN:
        return None
    detail = _detail(verdict, finding, envelope, head)
    if detail is None:
        return Check(name=C1, passed=True)
    return Check(name=C1, passed=False, detail=detail.value)
