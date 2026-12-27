"""The head commit's files as the corroboration stage reads them: each at most once."""

from __future__ import annotations

import io
import keyword
import re
import tokenize
from typing import Final

from crossguard_contracts import Manifest

from ..analysis.pysource import Scope, is_python_file, scope_spans, split_lines
from ..reasons.dispatch import read_module
from ..scanning.fs import read_regular, validate_repo_path
from ..types import ReviewContext

_SNIFF_BYTES: Final = 256

MAX_DEFINITIONS: Final = 250_000
"""The definitions held at one time, over all files. Past it those of the file
read first are let go, and read again when they are asked for. No file of the
size cap has more than half as many."""

MAX_PLACES: Final = 1_000_000
"""The places of names and literals held at one time, over all files, in the
same way."""

Spans = tuple[tuple[int, int], ...]
"""Places in a file's text, the lines joined by ``\\n``: start and end, sorted."""

_WORD: Final = re.compile(r"\w+")
_COMMENT: Final = re.compile(r"#|//")
_BREAKS: Final = frozenset(
    {
        tokenize.NEWLINE,
        tokenize.NL,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.COMMENT,
        tokenize.ENDMARKER,
    }
)


class HeadFiles:
    """Files of the head checkout, read once each; a refusal is remembered too.

    Anchors: a caller asks only for a path that code holds, a file of an
    envelope's ``given_material`` or the file of a finding of the run;
    ``read_regular`` walks the path without following a symlink and reads
    from the descriptor it checked; the size cap is
    ``gate.limits.max_file_bytes`` of the default branch's manifest (the
    contract's default without one). The pull request writes the bytes that
    come back and none of the three.

    The lines are counted as the verify stage's input builder counts them, so
    a line number of ``given_material`` names the same line here.
    """

    def __init__(self, ctx: ReviewContext) -> None:
        self._root = ctx.head_dir
        self._max_bytes = (ctx.manifest or Manifest()).gate.limits.max_file_bytes
        self._data: dict[str, bytes | None] = {}
        self._lines: dict[str, tuple[str, ...] | None] = {}
        self._definitions: dict[str, tuple[Scope, ...]] = {}
        self._code: dict[str, Spans] = {}

    def _read(self, path: str) -> bytes | None:
        if self._root is None or not validate_repo_path(path):
            return None
        try:
            return read_regular(self._root, path, max_bytes=self._max_bytes)
        except OSError:
            return None

    def data(self, path: str) -> bytes | None:
        """The file's bytes, or ``None`` when there is no checkout, the path is
        not a repository-relative one, or the file is not a regular file of at
        most the size cap reached without a symlink."""
        if path not in self._data:
            self._data[path] = self._read(path)
        return self._data[path]

    def python(self, path: str) -> bool:
        """Whether the file is read as Python: by its name, or by its first
        line when the name has no suffix. False for a file that cannot be read."""
        data = self.data(path)
        return data is not None and is_python_file(path, data[:_SNIFF_BYTES])

    def lines(self, path: str) -> tuple[str, ...] | None:
        """The file's lines, without their line ends, or ``None`` when it
        cannot be read or is not UTF-8 text.

        A Python file is split as Python splits it; any other file on ``\\n``
        only, and a carriage return that ends such a line is removed.
        """
        if path not in self._lines:
            data = self.data(path)
            python = self.python(path)
            self._lines[path] = None if data is None else _text_lines(data, python=python)
        return self._lines[path]

    def definitions(self, path: str) -> tuple[Scope, ...]:
        """Every function, method and class of a Python file, from its syntax
        tree; empty for any other file.

        Empty also for a file that ``read_module`` refuses: one CPython cannot
        parse, one that declares another encoding than UTF-8 and one with a
        lone carriage return. In the last two the tree could hold a definition,
        or a line number, that the text a model was shown does not have.
        """
        if path not in self._definitions:
            module = read_module(self.data(path)) if self.python(path) else None
            self._definitions[path] = () if module is None else scope_spans(module)
            _let_go(self._definitions, MAX_DEFINITIONS)
        return self._definitions[path]

    def code(self, path: str) -> Spans:
        """Where the names and literals of the file's code stand, as places in
        its lines joined by ``\\n``.

        For a Python file by its tokens: names that are no keyword, numbers
        and strings, and the names inside an f-string. A comment is none, and
        neither is a string that is a statement of its own, such as a
        docstring. A file that has no tokens, because it is not Python or does
        not parse, is read word by word up to the first ``#`` or ``//`` of
        each line.
        """
        if path not in self._code:
            text = "\n".join(self.lines(path) or ())
            spans = _token_spans(text) if self.python(path) else None
            self._code[path] = _word_spans(text) if spans is None else spans
            _let_go(self._code, MAX_PLACES)
        return self._code[path]


def _let_go[T](held: dict[str, tuple[T, ...]], most: int) -> None:
    """Drop the entries that were made first until at most ``most`` items are
    held. The newest entry always stays."""
    count = sum(map(len, held.values()))
    while count > most and len(held) > 1:
        count -= len(held.pop(next(iter(held))))


def _token_spans(text: str) -> Spans | None:
    """``HeadFiles.code`` by tokens; ``None`` when Python cannot read the text."""
    plain = " " + text[1:] if text.startswith("\ufeff") else text
    starts = [0]
    for line in plain.split("\n"):
        starts.append(starts[-1] + len(line) + 1)
    spans: list[tuple[int, int]] = []
    alone: list[tuple[int, int]] = []
    """The strings a statement starts with, until it is known whether it is more."""
    fresh, depth = True, 0
    lines = io.StringIO(plain, newline="\n")
    try:
        for token in tokenize.generate_tokens(lines.readline):
            place = (
                starts[token.start[0] - 1] + token.start[1],
                starts[token.end[0] - 1] + token.end[1],
            )
            ends = token.string == ";" or token.type in _BREAKS
            if token.type == tokenize.STRING and depth == 0 and (fresh or alone):
                alone.append(place)
                fresh = False
                continue
            if alone:
                spans.extend(() if ends else alone)
                alone = []
            if token.type in (tokenize.STRING, tokenize.NUMBER) or (
                token.type == tokenize.NAME and not keyword.iskeyword(token.string)
            ):
                spans.append(place)
            if token.type == tokenize.OP:
                depth += (token.string in "([{") - (token.string in ")]}")
            fresh = ends and depth == 0
    except (tokenize.TokenError, SyntaxError, ValueError, IndexError):
        return None
    return tuple(spans)


def _word_spans(text: str) -> Spans:
    spans: list[tuple[int, int]] = []
    start = 0
    for line in text.split("\n"):
        comment = _COMMENT.search(line)
        code = line if comment is None else line[: comment.start()]
        spans.extend(
            (start + word.start(), start + word.end())
            for word in _WORD.finditer(code)
            if not keyword.iskeyword(word.group())
        )
        start += len(line) + 1
    return tuple(spans)


def _text_lines(data: bytes, *, python: bool) -> tuple[str, ...] | None:
    if b"\x00" in data:
        return None
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return tuple(
        line.decode("utf-8").removesuffix("\r") for line in split_lines(data, python=python)
    )
