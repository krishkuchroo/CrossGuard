"""C1 grounding: is a verdict's citation in material that code holds (spec 5.2 step 6).

A citation is compared with three things the model did not write: what its
call was given (the envelope's ``given_material``), the finding the run holds,
and the lines of the head commit as code reads them. A comparison can only
fail the check.

What "verbatim" means here, and nothing else: in the quote, ``\\r\\n`` and a
lone ``\\r`` become ``\\n``, and white space before and after the whole quote
is removed. The cited text is the cited lines joined by ``\\n``. The quote
passes when it is a part of the cited text, character for character. Nothing
is folded to one case, no run of spaces is collapsed and no Unicode form is
normalised, on either side. A quote that would match only after such a
cleaning fails. That direction of error is the accepted one: a failed check
leaves a finding open, and a passed one may close it.

Nothing here logs, and no exception text holds a value of a verdict.
"""

from __future__ import annotations

import re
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

MAX_QUOTE_CHARS: Final = 20_000
"""A longer quote fails its point without a search."""

MAX_SYMBOL_CHARS: Final = 512
"""A longer symbol fails its point without a search."""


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
    """Whether every line of ``lines`` lies in ``ranges``, which neither
    overlap nor touch: the whole of it is then in one of them."""
    return any(start <= lines.start and lines.end <= end for start, end in ranges)


def _overlap(a: LineRange, b: LineRange) -> bool:
    return a.start <= b.end and b.start <= a.end


def _quote_found(quote: str, cited_text: str) -> bool:
    """Whether the quote is in the cited text as written (see the module's text)."""
    if len(quote) > MAX_QUOTE_CHARS:
        return False
    wanted = quote.replace("\r\n", "\n").replace("\r", "\n").strip()
    return bool(wanted) and wanted in cited_text


def _continues_identifier(char: str) -> bool:
    """Whether ``char`` can be a character of an identifier after its first."""
    return bool(char) and ("a" + char).isidentifier()


def _symbol_found(symbol: str, cited_text: str) -> bool:
    """Whether the symbol is in the cited text as a whole identifier.

    The symbol must be a dotted identifier, each part a Python identifier;
    anything else fails without a search. An occurrence counts only when no
    identifier character stands directly before or after it. The pattern is
    built from the escaped symbol, so no character of it is read as a pattern.
    """
    if len(symbol) > MAX_SYMBOL_CHARS:
        return False
    if not all(part.isidentifier() for part in symbol.split(".")):
        return False
    whole = re.compile(rf"(?<!\w){re.escape(symbol)}(?!\w)")
    for match in whole.finditer(cited_text):
        before = cited_text[match.start() - 1 : match.start()]
        after = cited_text[match.end() : match.end() + 1]
        if not _continues_identifier(before) and not _continues_identifier(after):
            return True
    return False


def _text_detail(
    head: HeadFiles, file: str, cited_lines: LineRange, quote: str | None, symbol: str | None
) -> GroundingDetail | None:
    """The quote and the symbol against the cited lines of the head file."""
    lines = head.lines(file)
    if lines is None:
        return GroundingDetail.FILE_NOT_READABLE
    if cited_lines.end > len(lines):
        return GroundingDetail.OUTSIDE_GIVEN_MATERIAL
    cited_text = "\n".join(lines[cited_lines.start - 1 : cited_lines.end])
    if quote is None or not _quote_found(quote, cited_text):
        return GroundingDetail.QUOTE_NOT_FOUND
    if symbol is None or not _symbol_found(symbol, cited_text):
        return GroundingDetail.SYMBOL_NOT_FOUND
    return None


def _detail(
    verdict: FindingVerdict, finding: Finding | None, envelope: VerdictEnvelope, head: HeadFiles
) -> GroundingDetail | None:
    """The first point the citation fails, or ``None`` when all four hold."""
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
    return _text_detail(head, file, cited_lines, verdict.evidence_quote, verdict.cited_symbol)


def ground_verdict(
    verdict: FindingVerdict, finding: Finding | None, envelope: VerdictEnvelope, head: HeadFiles
) -> Check | None:
    """The ``c1`` check of one verdict; ``None`` for ``needs_human``, which makes no claim.

    Four points, and the first that fails names the detail:

    1. the cited file is a file of the envelope's ``given_material`` and every
       cited line lies in its given ranges, and in the head file;
    2. the cited file is the finding's file and the cited lines overlap its lines;
    3. the quote is in the cited lines of the head file as written;
    4. the symbol is in the cited lines as a whole identifier.

    ``finding`` is the scanner finding the run holds for the verdict's id, or
    ``None``, which fails the check before the first point.

    Anchors: the envelope's ``given_material`` was written by code when the
    request was built; the finding is the one triage holds, written by the
    scan; the head lines are read by code, and only after the cited path was
    found equal to a path of ``given_material``. The pull request and the
    model can change what a verdict claims and nothing of what it is compared
    with. The function returns a check and can only fail it: no outcome is
    decided here.
    """
    if verdict.disposition is Disposition.NEEDS_HUMAN:
        return None
    detail = _detail(verdict, finding, envelope, head)
    if detail is None:
        return Check(name=C1, passed=True)
    return Check(name=C1, passed=False, detail=detail.value)
