"""The one shape of SQL statement a reason may be confirmed for.

A list of what is known to be safe, kept short on purpose: a statement that is
refused wrongly stays open for a person, and one that is accepted wrongly may
run a value as SQL.
"""

from __future__ import annotations

import re
from typing import Final

_MARK: Final = r"%s|%\(\w+\)s|\?|(?<![:\w]):[A-Za-z_]\w*"
PLACEHOLDER: Final = re.compile(_MARK)
"""Where a driver puts a value."""
_TOKEN: Final = re.compile(
    rf"(?P<place>{_MARK})|(?P<word>[A-Za-z_][\w.]*)"
    r"|(?P<number>\d+(?:\.\d+)?)|(?P<other>\S)"
)
_REFUSED: Final = re.compile(r"[^\x20-\x7e\s]|[$@\[\]{}\\`#]|--|/\*")
"""Other letters than ASCII, other kinds of name and string, and comments. Each
could hide a name or where a string ends."""

_QUOTED: Final = re.compile(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"")
_VERBS: Final = frozenset({"select", "insert", "update", "delete"})
_ONCE: Final = frozenset(
    {"insert", "update", "delete", "merge", "exec", "execute", "call", "into", "outfile", "."}
)
"""Words that start or run another statement, write a file, or join a name to
one that stands apart from it, as a word that ends in a dot does. ``into`` has
its place after ``insert``."""

_KEYWORDS: Final = frozenset(
    {
        *("in", "values", "and", "or", "not", "exists", "where", "on", "from", "join"),
        *("select", "union", "when", "then", "else", "like", "between", "any", "all"),
    }
)
_FUNCTIONS: Final = frozenset(
    {
        *("lower", "upper", "trim", "length", "coalesce", "nullif", "abs", "round"),
        *("count", "min", "max", "sum", "avg"),
    }
)
_OPERATORS: Final = frozenset("=<>!,(+-*/|")
_BEFORE_VALUE: Final = _OPERATORS | {
    *("like", "in", "and", "or", "not", "between", "limit", "offset", "then", "else", "when", "is"),
    "select",
}
"""What a value may stand after. Not ``from``, ``join``, ``into`` or
``update``: there a name stands, which no driver binds."""


def placeholders(text: str) -> int | None:
    """How many values ``text`` leaves to the driver, or None when it is not
    of the accepted shape.

    One SELECT, INSERT, UPDATE or DELETE. Whatever stands directly before a
    ``(`` is an operator, a keyword or a function of the short lists above, or
    the table of an INSERT; so the statement calls nothing else, wherever a
    value gets to. No placeholder is in quotes, before a letter, a digit or a
    quote, or where a name stands. There is no second statement, also none
    without a semicolon (``_ONCE``), no comment,
    and no ``%`` that is not a placeholder, which another formatting would read.
    """
    if _REFUSED.search(text) or any(PLACEHOLDER.search(part) for part in _QUOTED.findall(text)):
        return None
    plain = _QUOTED.sub(" '' ", text).strip().removesuffix(";").replace("%%", " ")
    if plain.replace("''", "").count("'") or '"' in plain:
        return None
    tokens = [(match.lastgroup, match.group().lower()) for match in _TOKEN.finditer(plain)]
    if not tokens or tokens[0][1] not in _VERBS:
        return None
    if re.search(rf"(?:{PLACEHOLDER.pattern})[\w']", plain):
        return None
    count, opened = 0, list[str]()
    for index, (kind, token) in enumerate(tokens):
        before = tokens[index - 1][1] if index else ""
        if token in _ONCE and index and not (token == "into" and before == "insert"):
            return None
        if kind == "word" and token.endswith("."):
            return None
        if kind == "place":
            in_place_of_a_table = before == "(" and opened[-1] in ("from", "join")
            if before not in _BEFORE_VALUE or in_place_of_a_table:
                return None
            count += 1
        elif token == "(":
            table = index == 3 and [t for _, t in tokens[:2]] == ["insert", "into"]
            if not table and before not in _OPERATORS | _KEYWORDS | _FUNCTIONS:
                return None
            opened.append(before)
        elif token == ")":
            if not opened:
                return None
            opened.pop()
        elif token in (";", "%"):
            return None
    return None if opened else count
