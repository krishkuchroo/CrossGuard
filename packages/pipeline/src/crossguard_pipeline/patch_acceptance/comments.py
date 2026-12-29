"""Whether a patch leaves the comments alone that say something to a tool or to
the next person.

``ast`` holds no comment, so two files that parse alike may differ in what a
linter, a type checker or a scanner passes over. A comment that a tool reads
(``reads_a_tool``) has to stand where it stood, and no comment may go: it may be
the one that says why a check must stay. A new comment in plain words is no
matter.

Which comments tools read cannot be listed whole. So besides the known words
everything in the form of a directive counts: one word with ``:``, ``=``, ``[``
or ``(`` behind it, or one word alone.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
from bisect import bisect_left
from collections import Counter
from collections.abc import Sequence
from typing import Final, NamedTuple

from .statements import Item

_WORDS: Final = re.compile(
    r"nosec|nosem|noqa|nosonar|gitleaks|semgrep|bandit|lgtm|codeql|sonar|snyk|checkov|trivy"
    r"|skipcq|deepsource|noinspection|nolint|nopep8|sourcery|cspell|jscpd|doctest"
    r"|-(?:disable|enable|ignore|suppress)|(?:disable|enable|ignore|suppress)-"
    r"|pragma|no[- ]cover|no[- ]branch|coverage"
    r"|type:|pyright|mypy|pytype|pyre-|pylint|flake8|pycodestyle|pydocstyle|ruff|isort"
    r"|fmt:|yapf|autopep8|cython:|coding[:=]|-\*-",
    re.IGNORECASE,
)
_DIRECTIVE: Final = re.compile(r"#[\s:!]*([\w.\-/]+)\s*(?:$|[:=\[(])")
_PLAIN_WORDS: Final = frozenset(
    {"note", "todo", "fixme", "security", "warning", "important", "hack", "example"}
)


class _Comment(NamedTuple):
    text: str
    line: int
    column: int
    alone: bool
    """Whether nothing else stands on its line."""


def reads_a_tool(comment: str) -> bool:
    """Whether a tool may read ``comment``, which starts with ``#``."""
    if _WORDS.search(comment) or comment.startswith("#!"):
        return True
    return any(
        found.group(1).lower() not in _PLAIN_WORDS
        for part in comment.split("#")
        if (found := _DIRECTIVE.match("#" + part)) is not None
    )


def _comments(source: bytes) -> list[_Comment]:
    return [
        _Comment(
            token.string.rstrip(),
            token.start[0],
            token.start[1],
            not token.line[: token.start[1]].strip(),
        )
        for token in tokenize.tokenize(io.BytesIO(source).readline)
        if token.type == tokenize.COMMENT
    ]


class _Places:
    """Says on which statement a comment stands, in words that are the same in
    both files when the statement is."""

    def __init__(self, items: Sequence[Item]) -> None:
        spans: list[tuple[int, int, int]] = []
        """First line, last line and index of each statement, or of the head
        of a compound one."""
        counted: Counter[tuple[object, ...]] = Counter()
        self._names: list[tuple[object, ...]] = []
        for index, item in enumerate(items):
            counted[item.key] += 1
            self._names.append((item.key, counted[item.key]))
            first = getattr(item.node, "lineno", 0)
            last = getattr(item.node, "end_lineno", None) or first
            body: list[ast.stmt] = getattr(item.node, "body", [])
            if body:
                last = max(first, min(last, body[0].lineno - 1))
            spans.append((first, last, index))
        self._spans = sorted(spans)
        # The innermost statement on a line starts last.
        self._on = {line: span for span in self._spans for line in range(span[0], span[1] + 1)}

    def of(self, comment: _Comment) -> tuple[object, ...]:
        """The statement a comment stands on; for one that has its line for
        itself between statements, the next one and its own column."""
        around = self._on.get(comment.line)
        if around is None:
            at = bisect_left(self._spans, (comment.line, 0, 0))
            following = self._names[self._spans[at][2]] if at < len(self._spans) else None
            return (following, comment.column)
        first, last, index = around
        # In a statement of several lines a tool reads the line, not the statement.
        return (self._names[index], last - first, comment.line - first, comment.alone)


def keeps_the_comments(
    sources: tuple[bytes, bytes], items: tuple[Sequence[Item], Sequence[Item]]
) -> bool:
    """Whether no comment is gone, and each one a tool reads is as often on the
    same statement as before. ``items`` are the statements of the two files, the
    reported call left out of their text, so that a repaired line may keep its
    comment."""
    before, after = _comments(sources[0]), _comments(sources[1])
    if Counter(c.text for c in before) - Counter(c.text for c in after):
        return False
    read: list[Counter[tuple[object, ...]]] = []
    for comments, statements in zip((before, after), items, strict=True):
        places = _Places(statements)
        read.append(Counter((c.text, places.of(c)) for c in comments if reads_a_tool(c.text)))
    return read[0] == read[1]
