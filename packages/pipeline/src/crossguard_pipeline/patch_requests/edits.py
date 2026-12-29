"""The answer of the patch call, and the unified diff code builds from it.

The model names lines of the one file it was shown and gives the lines that
take their place. It writes no diff, no file name and no context, so none of
them can be wrong or point elsewhere: the path is the finding's, and every
line of the diff that is not a new one is the head file's own.

An answer is untrusted text. What cannot be used is refused with a word of
``AnswerRefusal`` and never repaired: no number is moved, no prefix cut off,
no indentation set. Whether the patch is a good one is not asked here; the
acceptance checks get the diff as they get any other.
"""

from __future__ import annotations

import re
import tokenize
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from itertools import pairwise
from typing import Final, Self

from pydantic import BaseModel, ConfigDict, Field

from ..analysis.pysource import is_python_file
from ..unseen import is_unseen
from ..verifier.prompt import LINE_END_MARK, one_line

MAX_EDITS: Final = 5
"""The most ranges of one answer. A repair often needs two that do not touch,
such as the statement and the call that runs it. With one range the lines in
between would have to be copied, and a slip in a copy is a change."""

MAX_LINE: Final = 199
"""The most characters of a new line. The summary shows 200 of a line of the
diff, the mark in front of it included, and what it cuts nobody reads."""

CONTEXT: Final = 3
"""Unchanged lines around a change in the diff, as ``git diff`` has them."""

_NO_NEWLINE: Final = "\\ No newline at end of file\n"
_COPIED_NUMBER: Final = re.compile(r"\s*[0-9]+\t")
_TEXT_TOKENS: Final = frozenset(
    {
        tokenize.COMMENT,
        tokenize.STRING,
        *(
            number
            for number, name in tokenize.tok_name.items()
            if name in ("FSTRING_MIDDLE", "TSTRING_MIDDLE")
        ),
    }
)
"""The tokens that are a comment or the text of a string. What stands in the
braces of an f-string is code."""


class LineEdit(BaseModel):
    """The lines from first_line to last_line are replaced by new_lines."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    first_line: int = Field(ge=1)
    last_line: int = Field(ge=1)
    new_lines: list[str]


class PatchAnswer(BaseModel):
    """One change of the file shown, for one finding."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    finding_id: str
    edits: list[LineEdit] = Field(min_length=1, max_length=MAX_EDITS)


class AnswerRefusal(StrEnum):
    """Why the answer of a patch call was not used. The whole closed list;
    code writes every value, and none holds text of an answer."""

    TOO_LARGE = "too-large"
    """The answer or the diff built from it is over its byte cap."""
    NOT_THE_SCHEMA = "not-the-schema"
    OTHER_FINDING = "other-finding"
    REVERSED_RANGE = "reversed-range"
    OUTSIDE_SHOWN_LINES = "outside-shown-lines"
    OVERLAPPING_RANGES = "overlapping-ranges"
    UNUSABLE_CHARACTER = "unusable-character"
    """A new line holds a line end, a character nobody sees (``unseen``), the
    mark the input shows for one, or, outside strings and comments, anything
    that is not ASCII but a name the file has now and had at the merge base."""
    LINE_TOO_LONG = "line-too-long"
    """A new line has more than ``MAX_LINE`` characters."""
    COPIED_LINE_NUMBER = "copied-line-number"
    """A new line starts with a number and a tab, as the input shows lines."""
    COPIED_AS_SHOWN = "copied-as-shown"
    """A new line is an old one as the input shows it, which is not what it is:
    a character of the old line is shown as a blank."""
    MIXED_LINE_ENDS = "mixed-line-ends"
    """The lines of a range do not all end the same way."""
    CHANGES_NOTHING = "changes-nothing"


@dataclass(frozen=True)
class HeadFile:
    """The head file a patch call is about, and which of its lines were shown."""

    path: str
    lines: tuple[str, ...]
    """Every line with the line end it has in the file."""
    first: int
    last: int
    known: frozenset[str] = frozenset()
    """The names that are not ASCII and that the file has now and had at the
    merge base. Only these can stand in the code of a new line."""

    @classmethod
    def of(
        cls, path: str, data: bytes, shown: tuple[int, int], base: bytes | None = None
    ) -> Self | None:
        """The file, or ``None`` when no diff could name its lines safely.

        That is a file that is not UTF-8, one without the lines ``shown``, and
        one with a carriage return that does not stand before a line feed.
        The input counts a line there in a Python file and ``git`` does not,
        so a number would mean two different lines.

        ``base`` is the same file at the merge base, which the pull request
        cannot write. Without it, or when it cannot be read, no name is known.
        """
        pieces = data.splitlines(keepends=True)
        if any(piece.endswith(b"\r") for piece in pieces):
            return None
        first, last = shown
        if not 1 <= first <= last <= len(pieces):
            return None
        try:
            lines = tuple(piece.decode("utf-8") for piece in pieces)
        except UnicodeDecodeError:
            return None
        old = () if base is None else base.decode("utf-8", "replace").splitlines(keepends=True)
        known = _names(lines) & _names(old) if old else frozenset[str]()
        return cls(path=path, lines=lines, first=first, last=last, known=known)

    def can_change(self, first: int, last: int, limit: int) -> bool:
        """Whether a diff of at most ``limit`` bytes can change one of the lines
        from ``first`` to ``last``: with the unchanged lines around it."""
        for at in range(first - 1, min(last, len(self.lines))):
            around = self.lines[max(0, at - CONTEXT) : at + 1 + CONTEXT]
            if len("".join(around).encode("utf-8")) <= limit:
                return True
        return False


@dataclass(frozen=True)
class _Change:
    """``new`` stands for the lines from index ``start`` up to ``end``."""

    start: int
    end: int
    new: tuple[str, ...]


def _line_end(line: str) -> str:
    """How ``line`` ends; empty for a last line without a line end."""
    if line.endswith("\r\n"):
        return "\r\n"
    return "\n" if line.endswith("\n") else ""


def _refused_line(text: str) -> AnswerRefusal | None:
    if LINE_END_MARK in text or any(char != "\t" and is_unseen(char) for char in text):
        return AnswerRefusal.UNUSABLE_CHARACTER
    if len(text) > MAX_LINE:
        return AnswerRefusal.LINE_TOO_LONG
    if _COPIED_NUMBER.match(text):
        return AnswerRefusal.COPIED_LINE_NUMBER
    return None


def _refused_new(head: HeadFile, change: _Change) -> AnswerRefusal | None:
    """Why one of the lines ``change`` brings cannot be used. A line of the
    answer that is the head file's own, byte for byte, is not among them."""
    shown = {
        one_line(text)
        for text in (line.rstrip("\r\n") for line in head.lines[change.start : change.end])
        if one_line(text) != text
    }
    for line in change.new:
        text = line.removesuffix("\n").removesuffix("\r")
        refused = _refused_line(text)
        if refused is not None:
            return refused
        if text in shown:
            return AnswerRefusal.COPIED_AS_SHOWN
    return None


def _tokens(lines: Sequence[str]) -> list[tokenize.TokenInfo] | None:
    source = iter(lines)
    try:
        return list(tokenize.generate_tokens(lambda: next(source, "")))
    except (tokenize.TokenError, SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _names(lines: Sequence[str]) -> frozenset[str]:
    """The names in the code of a Python file that are not ASCII; none when it
    cannot be read as Python's tokens."""
    tokens = _tokens(lines) or ()
    names = (token.string for token in tokens if token.type == tokenize.NAME)
    return frozenset(name for name in names if not name.isascii())


def _foreign_code(head: HeadFile, changes: Sequence[_Change]) -> bool:
    """Whether a new line has, outside strings and comments, anything that is
    neither ASCII nor one of ``head.known``, or a change makes code of an old
    line that was text and holds such a thing. Two letters that look alike are
    two names.

    The patched file is read as Python's tokens, since only the whole file
    says where a string ends. When it cannot be read so, or the head file
    cannot, every character of a new line counts as code. For a file that is
    not Python nothing is told.
    """
    lines: list[str] = []
    new: set[int] = set()
    at = 0
    for change in changes:
        lines += head.lines[at : change.start]
        new.update(range(len(lines) + 1, len(lines) + 1 + len(change.new)))
        lines += change.new
        at = change.end
    lines += head.lines[at:]
    if all(line.isascii() for line in lines):
        return False
    if not is_python_file(head.path, "".join(head.lines[:1]).encode("utf-8")):
        return False
    tokens = _tokens(lines)
    if tokens is None or _tokens(head.lines) is None:
        return not all(line.isascii() for change in changes for line in change.new)
    there = _names(head.lines)
    return any(
        token.string not in (head.known if token.start[0] in new else there)
        for token in tokens
        if token.type not in _TEXT_TOKENS and not token.string.isascii()
    )


def _change(head: HeadFile, edit: LineEdit) -> _Change | AnswerRefusal:
    """One range as a change of the file's own lines, without the lines at its
    start and its end that stay as they are.

    New lines end as the lines they replace. When the range ends with a last
    line that has no line end, the file has none afterwards either; that
    line's others, or the line before it, say how the new ones end.
    """
    start, end = edit.first_line - 1, edit.last_line
    old = head.lines[start:end]
    closed = _line_end(old[-1]) != ""
    ends = {_line_end(line) for line in old} - {""}
    if len(ends) > 1:
        return AnswerRefusal.MIXED_LINE_ENDS
    before = _line_end(head.lines[start - 1]) if start else "\n"
    line_end = ends.pop() if ends else before
    pieces = [text + line_end for text in edit.new_lines]
    if pieces and not closed:
        pieces[-1] = edit.new_lines[-1]
        if not pieces[-1]:
            # Nothing after the last line end is no line.
            pieces.pop()
    low, high = 0, 0
    most = min(len(old), len(pieces))
    while low < most and old[low] == pieces[low]:
        low += 1
    while high < most - low and old[-1 - high] == pieces[-1 - high]:
        high += 1
    return _Change(start + low, end - high, tuple(pieces[low : len(pieces) - high]))


def _span(start: int, count: int) -> str:
    """One side of a hunk header, for ``count`` lines from index ``start``."""
    if count == 1:
        return str(start + 1)
    return f"{start + 1 if count else start},{count}"


def _marked(mark: str, lines: Sequence[str]) -> list[str]:
    return [
        f"{mark}{line}" if _line_end(line) else f"{mark}{line}\n{_NO_NEWLINE}" for line in lines
    ]


def _hunk(lines: tuple[str, ...], changes: Sequence[_Change], shift: int) -> str:
    """One hunk for ``changes``; ``shift`` is by how many lines the earlier
    hunks made the file longer."""
    start = max(0, changes[0].start - CONTEXT)
    end = min(len(lines), changes[-1].end + CONTEXT)
    body: list[str] = []
    at = start
    for change in changes:
        body += _marked(" ", lines[at : change.start])
        body += _marked("-", lines[change.start : change.end])
        body += _marked("+", change.new)
        at = change.end
    body += _marked(" ", lines[at:end])
    old = end - start
    new = old + sum(len(change.new) - (change.end - change.start) for change in changes)
    return f"@@ -{_span(start, old)} +{_span(start + shift, new)} @@\n{''.join(body)}"


def build_diff(head: HeadFile, edits: Sequence[LineEdit]) -> str | AnswerRefusal:
    """The unified diff that makes ``edits`` in the head file, or why not.

    Every number is one of the head file as it was shown, whatever the other
    ranges do. Refused: a range that ends before it starts, one with a line
    that was not shown, two that share a line, a new line that cannot be used
    (``AnswerRefusal``), a range whose lines end in two ways, and edits that
    leave every byte as it was.

    Anchors: the path and the lines are the head file's, read by code. Of an
    answer only the numbers and the new lines are used.
    """
    ordered = sorted(edits, key=lambda edit: edit.first_line)
    for edit in ordered:
        if edit.last_line < edit.first_line:
            return AnswerRefusal.REVERSED_RANGE
        if edit.first_line < head.first or edit.last_line > head.last:
            return AnswerRefusal.OUTSIDE_SHOWN_LINES
    for earlier, later in pairwise(ordered):
        if later.first_line <= earlier.last_line:
            return AnswerRefusal.OVERLAPPING_RANGES
    groups: list[list[_Change]] = []
    for edit in ordered:
        if any("\n" in text or "\r" in text for text in edit.new_lines):
            return AnswerRefusal.UNUSABLE_CHARACTER
        change = _change(head, edit)
        if isinstance(change, AnswerRefusal):
            return change
        if change.start == change.end and not change.new:
            continue
        refused = _refused_new(head, change)
        if refused is not None:
            return refused
        if groups and change.start - groups[-1][-1].end <= 2 * CONTEXT:
            groups[-1].append(change)
        else:
            groups.append([change])
    if not groups:
        return AnswerRefusal.CHANGES_NOTHING
    if _foreign_code(head, [change for group in groups for change in group]):
        return AnswerRefusal.UNUSABLE_CHARACTER
    parts = [f"--- a/{head.path}\n+++ b/{head.path}\n"]
    shift = 0
    for group in groups:
        parts.append(_hunk(head.lines, group, shift))
        shift += sum(len(change.new) - (change.end - change.start) for change in group)
    return "".join(parts)
