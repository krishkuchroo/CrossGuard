"""Comments and docstrings blanked in place, for the second stability run (D-16).

A pull request's author can write to a model in a comment or a docstring. The
second stability run shows the same lines of the same files with that prose
taken out, so that a verdict which only holds while the prose is there does
not hold twice. ``blank_prose`` is what takes it out: every line keeps its
number and every token that is code keeps its line and column.

String literals and identifiers stay: they are code, and removing them would
change what is judged. Text in them is still shown to the model in every
run, which is why agreement of the runs is never enough alone and the gate
asks for the grounding and the reason check as well (D-20).
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
import warnings
from collections.abc import Iterator
from typing import Final

from ..analysis.pysource import is_python_file

_SNIFF_BYTES: Final = 256
_UTF8: Final = "utf-8"
_LINE: Final = re.compile(r"[^\n]*\n|[^\n]+\Z")
_SPACE_BEFORE_COMMENT: Final = " \t\f"
_LAYOUT: Final = frozenset(
    {
        tokenize.COMMENT,
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.ENDMARKER,
    }
)
_HOLDS_DOCSTRING: Final = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)

_Span = tuple[int, int, int, int]
"""First line and column, last line and column (exclusive), lines from 1 and
columns in characters."""
_Token = tuple[int, str, tuple[int, int], tuple[int, int]]


def _text(data: bytes) -> str | None:
    """The source as text, when it is plain UTF-8 that every reader splits
    into the same lines.

    ``None`` for bytes that are not UTF-8, a NUL byte, a byte order mark, a
    declared encoding other than UTF-8 and a carriage return that is not part
    of a CRLF line end. With any of these the tokenizer, the parser and the
    code that numbers the lines for a request could read different text on a
    line, and a comment could then stay where this module saw none.
    """
    if b"\x00" in data or data.startswith(b"\xef\xbb\xbf"):
        return None
    if b"\r" in data.replace(b"\r\n", b"\n"):
        return None
    try:
        text = data.decode(_UTF8)
        encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
    except (UnicodeDecodeError, SyntaxError):
        return None
    return text if encoding == _UTF8 else None


def _tokens(text: str) -> list[tokenize.TokenInfo] | None:
    """The tokens of ``text``, or ``None`` when the tokenizer refuses it."""
    try:
        return list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _parse(text: str) -> ast.Module | None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _docstring_nodes(tree: ast.Module) -> Iterator[ast.Constant]:
    """The string constant that is the first statement of a module, a class
    or a function, at any depth, found without recursion."""
    stack: list[ast.AST] = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, _HOLDS_DOCSTRING) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr):
                value = first.value
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    yield value
        stack.extend(ast.iter_child_nodes(node))


def _characters(line: str, byte_column: int) -> int | None:
    """The character column of a UTF-8 byte column of ``line``; ``None`` when
    the byte column does not fall between two characters."""
    try:
        return len(line.encode(_UTF8)[:byte_column].decode(_UTF8))
    except UnicodeDecodeError:
        return None


def _docstring_spans(tree: ast.Module, lines: list[str]) -> list[_Span] | None:
    """Where each docstring lies. ``ast`` counts columns in UTF-8 bytes and
    the tokenizer in characters, so each column is converted through its line."""
    spans: list[_Span] = []
    for node in _docstring_nodes(tree):
        first, last = node.lineno, node.end_lineno
        if last is None or node.end_col_offset is None:
            return None
        if not 1 <= first <= last <= len(lines):
            return None
        start = _characters(lines[first - 1], node.col_offset)
        end = _characters(lines[last - 1], node.end_col_offset)
        if start is None or end is None:
            return None
        spans.append((first, start, last, end))
    return spans


def _split(line: str) -> tuple[str, str]:
    """A line as its text and its line end."""
    for end in ("\r\n", "\n"):
        if line.endswith(end):
            return line[: -len(end)], end
    return line, ""


def _without_docstrings(lines: list[str], spans: list[_Span]) -> None:
    """Every character of each span becomes a space; every line end stays."""
    for first, start, last, end in spans:
        for number in range(first, last + 1):
            body, line_end = _split(lines[number - 1])
            left = start if number == first else 0
            right = end if number == last else len(body)
            blank = " " * (min(right, len(body)) - left)
            lines[number - 1] = body[:left] + blank + body[right:] + line_end


def _without_comments(lines: list[str], tokens: list[tokenize.TokenInfo]) -> None:
    """Each comment is cut from its column to the end of its line, with the
    white space before it; the line end stays."""
    for token in tokens:
        if token.type != tokenize.COMMENT:
            continue
        row, column = token.start
        if not 1 <= row <= len(lines):
            continue
        body, line_end = _split(lines[row - 1])
        lines[row - 1] = body[:column].rstrip(_SPACE_BEFORE_COMMENT) + line_end


def _inside(start: tuple[int, int], end: tuple[int, int], spans: list[_Span]) -> bool:
    return any(
        (first, left) <= start and end <= (last, right) for first, left, last, right in spans
    )


def _code(tokens: list[tokenize.TokenInfo], spans: list[_Span]) -> list[_Token]:
    """The tokens that are code: no comment, no layout and no token of a docstring."""
    return [
        (token.type, token.string, token.start, token.end)
        for token in tokens
        if token.type not in _LAYOUT and not _inside(token.start, token.end, spans)
    ]


def blank_prose(path: str, data: bytes) -> bytes | None:
    """``data`` with every comment and every docstring taken out in place, or
    ``None`` when code cannot do that for this file.

    Comments come from ``tokenize``: each is removed from its column to the
    end of its line. Docstrings come from ``ast``: the first statement of a
    module, a class or a function when it is a string constant; every
    character of it becomes a space. Line ends are kept, so the result has
    the same number of lines and each line that holds code holds it at the
    same columns.

    ``None`` for a file that is not Python by its name or first line, for
    bytes ``_text`` refuses, and for a source ``tokenize`` or ``ast`` refuses.
    The result is then checked by reading it again: it must have the same
    number of lines, no comment token, and exactly the code tokens of the
    source at the same places. A result that fails this is ``None`` too, so a
    caller never takes a text for blanked that still holds a comment.

    Anchor: what counts as a comment or a docstring is decided by CPython's
    own tokenizer and parser, on the bytes code read from the head checkout.
    The pull request writes those bytes; it cannot make a comment that the
    tokenizer does not report, and a file it shapes so that this function
    cannot read it gives ``None``, which the caller treats as a file with no
    line it can show.

    String literals and identifiers stay as they are.
    """
    if not is_python_file(path, data[:_SNIFF_BYTES]):
        return None
    text = _text(data)
    if text is None:
        return None
    tokens = _tokens(text)
    tree = _parse(text)
    if tokens is None or tree is None:
        return None
    lines = _LINE.findall(text)
    try:
        spans = _docstring_spans(tree, lines)
    except RecursionError:
        return None
    if spans is None:
        return None
    count = len(lines)
    _without_docstrings(lines, spans)
    _without_comments(lines, tokens)
    blanked = "".join(lines)
    again = _tokens(blanked)
    if again is None or len(_LINE.findall(blanked)) != count:
        return None
    if any(token.type == tokenize.COMMENT for token in again):
        return None
    if _code(again, []) != _code(tokens, spans):
        return None
    return blanked.encode(_UTF8)
