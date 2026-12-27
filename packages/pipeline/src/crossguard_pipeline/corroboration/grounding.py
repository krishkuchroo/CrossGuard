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

A net-new claim is held to the first, third and fourth point of a verdict's
check, and its lines must lie in or next to the diff (``ChangedWindows``).

Nothing here logs, and no exception text holds a value of a verdict or a claim.
"""

from __future__ import annotations

import re
import unicodedata
from bisect import bisect_left
from contextlib import suppress
from typing import Final, NamedTuple

from crossguard_contracts import (
    Check,
    CorroborationCheck,
    Disposition,
    Finding,
    FindingVerdict,
    LineRange,
    Manifest,
    NetNewFinding,
    SurfaceClass,
    VerdictEnvelope,
)

from ..analysis.linediff import line_changes
from ..analysis.pysource import enclosing_definition
from ..scanning.fs import read_regular
from ..types import ChangedFile, ReviewContext
from ..verifier.material import RemovedLine, changed_windows, merge_ranges, removed_lines
from ..verifier.prompt import one_line
from .details import GroundingDetail
from .head import HeadFiles, Spans

C1: Final = CorroborationCheck.C1_GROUNDING.value

MAX_QUOTE_CHARS: Final = 20_000
"""A longer quote fails its point without a search."""

MAX_SYMBOL_CHARS: Final = 512
"""A longer symbol fails its point without a search."""

_CWE: Final = re.compile(r"CWE-([0-9]{1,6})")


def cwe_number(cwe: str) -> int | None:
    """The number of a CWE id that code takes: one to six ASCII digits, and not zero.

    The contract's pattern also lets through a number of any length and digits
    of other scripts. A net-new finding's rule id and severity are written
    from this number, so anything else is refused here.
    """
    match = _CWE.fullmatch(cwe)
    number = 0 if match is None else int(match.group(1))
    return number or None


def given_file(envelope: VerdictEnvelope, cited_file: str) -> str | None:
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


def lines_overlap(a: LineRange, b: LineRange) -> bool:
    """Whether two ranges of one file share a line."""
    return a.start <= b.end and b.start <= a.end


def _wanted(quote: str) -> str:
    """The quote as it is searched for (see the module's text); empty when it is
    blank or over the length bound."""
    if len(quote) > MAX_QUOTE_CHARS:
        return ""
    return quote.replace("\r\n", "\n").replace("\r", "\n").strip()


def _holds_code(wanted: str, cited_text: str, offset: int, code: Spans) -> bool:
    """Whether the quote, at one of its places in the cited text, holds a whole
    name or literal of the code.

    ``offset`` is where the cited text starts in the file's text, and ``code``
    are the places of ``HeadFiles.code``. A bracket, a part of a word, a
    keyword, a comment and a docstring say nothing about what the code does,
    so a quote of nothing else is no evidence for a verdict.
    """
    place = cited_text.find(wanted)
    while place >= 0:
        first = bisect_left(code, (offset + place, 0))
        if first < len(code) and code[first][1] <= offset + place + len(wanted):
            return True
        place = cited_text.find(wanted, place + 1)
    return False


def _quoted(wanted: str, cited_text: str, removed: str) -> bool:
    """Whether a claim's quote is in the cited lines, or in the lines removed
    there, as the input showed them: with the characters some reader takes for
    a line end written as escapes (``prompt.one_line``)."""
    shown = one_line(wanted)
    return shown in one_line(cited_text) or shown in one_line(removed)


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


def _names_definition(symbol: str, head: HeadFiles, file: str, cited_lines: LineRange) -> bool:
    """Whether the symbol names the definition the cited lines belong to.

    The definition is the innermost function, method or class whose own lines,
    decorators included, hold every cited line. Code finds it in the syntax
    tree of the head file (``HeadFiles.definitions``), so a name in a comment
    or a string is none, and so is a lambda. Its qualified name is the names
    of the definitions around it and its own, joined by dots
    (``Store.load``, ``outer.inner``).

    The symbol must equal that qualified name, or be a whole ending of it that
    starts after a dot: for ``Store.load`` the symbols ``Store.load`` and
    ``load`` count, and ``Store``, ``self.load`` and ``store.Store.load`` do
    not. A definition further out never counts, because its other lines are
    not what was cited.

    A name may hold any letter Python takes. Letters of two scripts that look
    alike stay two letters: ``load`` with a Cyrillic ``\u0430`` is not ``load``.
    Python itself reads the compatibility forms of a letter, and an accent
    written apart from it, as one letter (NFKC), and so are both sides here: a
    definition written with the ligature ``\ufb01`` is the function ``fix``.
    That is harmless, because it is not another function that looks alike but
    the same name to Python: a second definition written plainly would replace
    it.
    """
    definition = enclosing_definition(head.definitions(file), cited_lines.start, cited_lines.end)
    if definition is None or len(symbol) > MAX_SYMBOL_CHARS:
        return False
    wanted = unicodedata.normalize("NFKC", symbol)
    if not all(part.isidentifier() for part in wanted.split(".")):
        return False
    return wanted == definition.name or f".{definition.qualname}".endswith(f".{wanted}")


def _names_any_definition(symbol: str, head: HeadFiles, file: str) -> bool:
    """Whether the symbol's last part is the name of a definition of the file.
    Asked only for a claim that quotes a removed line at its place: what that
    line protected, a route below a removed hook, may stand anywhere."""
    last = unicodedata.normalize("NFKC", symbol).rpartition(".")[2]
    return any(definition.name == last for definition in head.definitions(file))


def _text_detail(
    head: HeadFiles,
    file: str,
    cited_lines: LineRange,
    quote: str | None,
    symbol: str | None,
    *,
    dismisses: bool = False,
    removed: str = "",
) -> GroundingDetail | None:
    """The quote and the symbol against the cited lines of the head file.

    Only for a dismissal the quote must also hold code (``_holds_code``). A
    claim of a weakness can rest on ``return True`` or ``pass``, and refusing
    it for its quote would lose a finding.

    ``removed`` is the text a claim may quote besides: the lines the pull
    request removed at the cited place (``ChangedWindows.removed_at``). For a
    dismissal it is empty, since what is gone makes nothing harmless.
    """
    lines = head.lines(file)
    if lines is None:
        return GroundingDetail.FILE_NOT_READABLE
    if cited_lines.end > len(lines):
        return GroundingDetail.OUTSIDE_GIVEN_MATERIAL
    cited_text = "\n".join(lines[cited_lines.start - 1 : cited_lines.end])
    wanted = "" if quote is None else _wanted(quote)
    if not wanted:
        return GroundingDetail.QUOTE_NOT_FOUND
    if wanted not in cited_text and not _quoted(wanted, cited_text, removed):
        return GroundingDetail.QUOTE_NOT_FOUND
    offset = sum(len(line) + 1 for line in lines[: cited_lines.start - 1])
    if dismisses and not _holds_code(wanted, cited_text, offset, head.code(file)):
        return GroundingDetail.QUOTE_WITHOUT_CODE
    if symbol is None:
        return GroundingDetail.SYMBOL_NOT_FOUND
    if (
        _symbol_found(symbol, cited_text)
        or _symbol_found(symbol, removed)
        or _names_definition(symbol, head, file, cited_lines)
        or (one_line(wanted) in one_line(removed) and _names_any_definition(symbol, head, file))
    ):
        return None
    # A claim is not lost for a letter Python reads as another one.
    plain, *texts = (unicodedata.normalize("NFKC", t) for t in (symbol, cited_text, removed))
    if dismisses or not any(_symbol_found(plain, text) for text in texts):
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
    file = given_file(envelope, cited_file)
    if file is None or not _inside(_given_ranges(envelope, file), cited_lines):
        return GroundingDetail.OUTSIDE_GIVEN_MATERIAL
    if file != finding.file or not lines_overlap(cited_lines, finding.lines):
        return GroundingDetail.NO_OVERLAP_WITH_FINDING
    return _text_detail(
        head,
        file,
        cited_lines,
        verdict.evidence_quote,
        verdict.cited_symbol,
        dismisses=verdict.disposition is Disposition.FALSE_POSITIVE,
    )


def ground_verdict(
    verdict: FindingVerdict, finding: Finding | None, envelope: VerdictEnvelope, head: HeadFiles
) -> Check | None:
    """The ``c1`` check of one verdict; ``None`` for ``needs_human``, which makes no claim.

    Four points, and the first that fails names the detail:

    1. the cited file is a file of the envelope's ``given_material`` and every
       cited line lies in its given ranges, and in the head file;
    2. the cited file is the finding's file and the cited lines overlap its lines;
    3. the quote is in the cited lines of the head file as written, and for a
       ``false_positive`` it holds a whole name or literal of the code there
       (``_holds_code``);
    4. the symbol is in the cited lines as a whole identifier, or it is the
       name of the innermost definition around them (``_names_definition``).

    ``finding`` is the scanner finding the run holds for the verdict's id, or
    ``None``, which fails the check before the first point.

    Anchors: the envelope's ``given_material`` was written by code when the
    request was built; the finding is the one triage holds, written by the
    scan; the head lines are read by code, and only after the cited path was
    found equal to a path of ``given_material``; the definition around the
    cited lines is found by code in the syntax tree of that file. The pull
    request writes the names in its file and can choose any name for the
    function its code sits in. That gains it nothing here: the name says where
    the cited lines are and is no evidence that they are harmless, which is
    for ``c2`` and ``c3``. The model can change what a verdict claims and
    nothing of what it is compared with. The function returns a check and can
    only fail it: no outcome is decided here.
    """
    if verdict.disposition is Disposition.NEEDS_HUMAN:
        return None
    detail = _detail(verdict, finding, envelope, head)
    if detail is None:
        return Check(name=C1, passed=True)
    return Check(name=C1, passed=False, detail=detail.value)


class ChangedWindows:
    """For a head file, the lines a net-new claim may cite: its windows of changed lines.

    "In or next to the diff" is exactly what the verify stage's input builder
    shows as changed lines: for a changed file on a production surface, each
    changed line and each place a line was removed with ``CONTEXT_LINES`` on
    each side, and the whole file when it was added or cannot be compared.
    These are the builder's windows before it merges them with the windows of
    scanner findings, and they come from the builder's own function
    (``verifier.material.changed_windows``). No second rule for "next to" is
    written here. A file that did not change, and a changed file off the
    production surface, has no window; lines that were shown only because a
    scanner finding is near them are in none.

    Anchors: the changed files are the diff's own list; the surface is the
    default branch manifest's; which lines changed is computed from the bytes
    of the merge base and of the head, not read from the pull request's text.
    The windows of a file are computed at most once, and only for a path that
    code wrote into an envelope's ``given_material``.
    """

    def __init__(self, ctx: ReviewContext, head: HeadFiles) -> None:
        self._ctx = ctx
        self._head = head
        self._manifest = ctx.manifest or Manifest()
        self._windows: dict[str, tuple[tuple[int, int], ...] | None] = {}
        self._removed: dict[str, tuple[RemovedLine, ...]] = {}
        self._bases: dict[str, bytes | None] = {}

    def _entry(self, path: str) -> ChangedFile | None:
        """The entry the input builder takes for ``path``: the first that is not a removal."""
        for entry in self._ctx.changed_files:
            if entry.status != "removed" and entry.path == path:
                return entry
        return None

    def _on_production_surface(self, path: str) -> bool:
        try:
            return self._manifest.surface_for(path) is SurfaceClass.PRODUCTION
        except ValueError:
            return False

    def _base(self, name: str) -> bytes | None:
        root = self._ctx.merge_base_dir
        if name not in self._bases:
            self._bases[name] = None
            if root is not None:
                limit = self._manifest.gate.limits.max_file_bytes
                with suppress(OSError):
                    self._bases[name] = read_regular(root, name, max_bytes=limit)
        return self._bases[name]

    def _compute(self, path: str) -> tuple[tuple[int, int], ...] | None:
        data, lines = self._head.data(path), self._head.lines(path)
        if data is None or lines is None:
            return None
        entry = self._entry(path)
        if entry is None or not self._on_production_surface(path):
            return ()
        windows = changed_windows(
            entry, data, self._base, python=self._head.python(path), count=len(lines)
        )
        return merge_ranges(windows)

    def of(self, path: str) -> tuple[tuple[int, int], ...] | None:
        """The windows of ``path``, merged; empty when it has none; ``None``
        when the head file cannot be read as text."""
        if path not in self._windows:
            self._windows[path] = self._compute(path)
        return self._windows[path]

    def removed_at(self, path: str, lines: LineRange) -> str:
        """The lines the pull request removed at ``lines``: before one of them
        or right after the last. A line whose place is not known counts at
        every place.

        Anchor: which lines are gone, and where they stood, is computed by the
        input builder's own functions from the bytes of the merge base and of
        the head. A claim that quotes one says something true about the change.
        """
        if path not in self._removed:
            self._removed[path] = self._removed_lines(path)
        return "\n".join(
            line.text or ""
            for line in self._removed[path]
            if line.at == 0 or lines.start <= line.at <= lines.end + 1
        )

    def _removed_lines(self, path: str) -> tuple[RemovedLine, ...]:
        entry, data = self._entry(path), self._head.data(path)
        base = None if entry is None else self._base(entry.previous_path or path)
        if data is None or base is None:
            return ()
        python = self._head.python(path)
        changes = line_changes(base, data, python=python)
        return removed_lines(changes, base, python=python, may_show=True)


class ClaimPlace(NamedTuple):
    """A grounded claim's place in words that code wrote."""

    file: str
    """The cited path as the envelope's ``given_material`` writes it."""
    number: int
    """The number of the cited CWE."""


def place_claim(
    claim: NetNewFinding, envelope: VerdictEnvelope, head: HeadFiles, changed: ChangedWindows
) -> ClaimPlace | GroundingDetail:
    """A grounded claim's place, or why the claim is not grounded.

    In this order, and the first failure is the reason: the CWE is one code
    takes (``cwe_number``); the cited file is a file of the envelope's
    ``given_material`` and every cited line lies in its given ranges; every
    cited line lies in the file's windows of changed head lines
    (``ChangedWindows``); the quote is in the cited lines as written, or in
    the lines the pull request removed there (``ChangedWindows.removed_at``);
    the symbol is in either as a whole identifier or names the innermost
    definition around the lines, or any definition of the file when the quote
    is a removed line.

    A file that holds a secret finding, and a file on the manifest's
    ``secret_paths``, is never in ``given_material``, so a claim about one
    fails at the second step, before any file is read.

    Anchors: as for ``ground_verdict``, and the windows are computed by code
    from the two checkouts. A claim that fails becomes no finding; nothing a
    claim says can make it pass.
    """
    number = cwe_number(claim.cwe)
    if number is None:
        return GroundingDetail.CWE_NOT_USABLE
    file = given_file(envelope, claim.cited_file)
    if file is None or not _inside(_given_ranges(envelope, file), claim.cited_lines):
        return GroundingDetail.OUTSIDE_GIVEN_MATERIAL
    windows = changed.of(file)
    if windows is None:
        return GroundingDetail.FILE_NOT_READABLE
    if not _inside(windows, claim.cited_lines):
        return GroundingDetail.NOT_NEAR_DIFF
    detail = _text_detail(
        head,
        file,
        claim.cited_lines,
        claim.evidence_quote,
        claim.cited_symbol,
        removed=changed.removed_at(file, claim.cited_lines),
    )
    return ClaimPlace(file, number) if detail is None else detail


def ground_claim(
    claim: NetNewFinding, envelope: VerdictEnvelope, head: HeadFiles, changed: ChangedWindows
) -> GroundingDetail | None:
    """Why a net-new claim is not grounded, or ``None`` when it is (``place_claim``)."""
    placed = place_claim(claim, envelope, head, changed)
    return placed if isinstance(placed, GroundingDetail) else None
