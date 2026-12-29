"""Where in the text of a query a value stands, and where a piece of the query.

A placeholder holds one value. What a program puts into the text may be more: a
list for ``in (...)``, a condition, the name of a column. Bound as one value it
no longer does what it did, and nothing fails: ``not in ('1,2,3')`` leaves out
no row. So a value that was put into the text may be bound only where nothing
but one value can stand:

* right after a comparison, ``like``, ``limit`` or ``offset``;
* as one whole item of ``values (...)``, when the statement names its columns and
  has as many items.

A value in single quotes may stand anywhere but in a list: there it may close
the quote and go on (``'","'.join``), or hold less or more than the columns. What
double quotes hold may be a name, so they count as none.

Everything else is a piece of the query. This reads less than a database does,
and says "a piece" when it cannot tell.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final


class Hole(StrEnum):
    """How a value gets into a query."""

    BOUND = "bound"
    PLAIN = "plain"
    """Put into the text, outside single quotes."""
    QUOTED = "quoted"
    """Put into the text between single quotes."""


_HOLE: Final = "\0"
_TOKEN: Final = re.compile(r"\0|\w[\w$]*|<>|!=|<=|>=|\S")
_LITERAL: Final = re.compile(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"")
_BEFORE: Final = frozenset({"=", "<>", "!=", "<", ">", "<=", ">=", "like", "limit", "offset"})
_EDGE_BEFORE: Final = frozenset(" =<>(,")
_EDGE_AFTER: Final = frozenset(" ),;")


@dataclass
class _Group:
    """What stands between two parentheses."""

    opener: str
    columns: int
    """For the items of ``values``, how many columns the statement names."""
    items: int = 1
    holes: list[tuple[int, bool]] = field(default_factory=list[tuple[int, bool]])
    """The holes directly in it, and whether each is an item of its own."""


def pieces_of_the_query(texts: Sequence[str], holes: Sequence[Hole]) -> list[bool]:
    """For each hole between two of ``texts``, whether it may be more than one
    value."""
    if any(_HOLE in text for text in texts):
        return [True] * len(holes)
    query = _HOLE.join(_LITERAL.sub(" 0 ", text) for text in texts).lower()
    found = list(_TOKEN.finditer(query))
    tokens = ["", *(match.group() for match in found), "", ""]
    open_groups = [_Group("", 0)]
    closed = _Group("", 0)
    value = [False] * len(holes)
    number = -1
    for at, match in enumerate(found, 1):
        token, before, after = tokens[at], tokens[at - 1], tokens[at + 1]
        group = open_groups[-1]
        if token == "(":
            more = before == "," and closed.opener == "values"
            columns = closed.items if before == "values" and tokens[at - 2] == ")" else 0
            columns = closed.columns if more else columns
            open_groups.append(_Group("values" if more else before, columns))
        elif token == ")" and len(open_groups) > 1:
            closed = open_groups.pop()
            if closed.opener == "values":
                for index, alone in closed.holes:
                    value[index] = alone and closed.items == closed.columns
        elif token == ",":
            group.items += 1
        elif token == _HOLE:
            number += 1
            left, right = query[: match.start()][-1:], query[match.end() :][:1]
            clean = (not left or left in _EDGE_BEFORE) and (not right or right in _EDGE_AFTER)
            clean = clean and after not in ("(", ".", _HOLE)
            group.holes.append((number, clean and before in ("(", ",") and after in (")", ",")))
            if holes[number] is Hole.QUOTED:
                value[number] = group.opener != "in"
            else:
                value[number] = clean and before in _BEFORE
    return [not one for one in value]
