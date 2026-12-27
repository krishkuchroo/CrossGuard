"""Whether a fixed SQL statement leaves its values to the driver.

A second argument next to a fixed statement does not prove that a value is
bound. A wrapper may format it in, which shows in quotes round the placeholder,
and a statement may run the value as another statement. What is accepted here
is a list of known shapes; everything else is refused.
"""

from __future__ import annotations

import re
from typing import Final

_PLACEHOLDER: Final = r"%s|%\(\w+\)s|\?|(?<![:\w]):[A-Za-z_]\w*|\$\d+|(?<![@\w])@[A-Za-z_]\w*"
_ANY: Final = re.compile(_PLACEHOLDER)
_TOKEN: Final = re.compile(
    rf"(?P<place>{_PLACEHOLDER})|(?P<word>[A-Za-z_][\w.]*)|(?P<other>\S)", re.ASCII
)
_VERBS: Final = frozenset({"select", "insert", "update", "delete", "replace", "with", "values"})
"""How a statement may start. ``exec``, ``execute``, ``call``, ``prepare`` and
``do`` can run a value as code."""

_BEFORE: Final = frozenset(
    {
        *("like", "ilike", "in", "and", "or", "not", "between", "limit", "offset", "values"),
        *("then", "else", "when", "is", "select", "escape", "to", "regexp", "rlike", "glob"),
        *("match", "any", "all", "distinct", "by"),
    }
)
"""The words a value may stand after. Not ``from``, ``join``, ``into`` or
``table``: there a name stands, which no driver binds."""

_AROUND: Final = frozenset(
    {
        *("", "in", "values", "and", "or", "not", "exists", "any", "all", "some", "as", "on"),
        *("where", "select", "when", "then", "else", "between", "like", "from", "join", "union"),
        *("lower", "upper", "trim", "ltrim", "rtrim", "length", "substr", "substring", "round"),
        *("coalesce", "nullif", "ifnull", "abs", "min", "max", "sum", "count", "avg", "cast"),
        *("concat", "date", "datetime", "greatest", "least", "now", "over", "filter"),
    }
)
"""The words before a bracket that may hold a value: keywords, and functions
that treat it as data. ``dblink``, ``query_to_xml``, ``load_extension`` and
others run or load what they are given."""

_OPERATORS: Final = frozenset("=<>!~,(+-*/|")


def _without_strings(text: str) -> str | None:
    """The statement with each quoted part replaced by ``''``; None when a
    quoted part holds a placeholder or does not end."""
    kept: list[str] = []
    index = 0
    while index < len(text):
        quote = text[index]
        if quote not in "'\"`":
            kept.append(quote)
            index += 1
            continue
        end = index + 1
        while True:
            end = text.find(quote, end)
            if end < 0:
                return None
            if text[end + 1 : end + 2] != quote:
                break
            end += 2
        if _ANY.search(text[index + 1 : end]):
            return None
        kept.append("''")
        index = end + 1
    return "".join(kept)


def binds_values(text: str) -> bool:
    """Whether ``text`` is one statement of a known kind with at least one
    placeholder, and every placeholder stands where a driver binds a value.

    Refused: a placeholder in quotes, next to a letter or digit, after a word
    that wants a name, or inside a function that is not on the list; a second
    statement; a comment, a backslash next to quotes and a dollar quote, which
    could hide where a string ends; a ``%`` or a brace that is no placeholder,
    which another formatting would read.
    """
    if any(mark in text for mark in ("--", "/*", "{", "}")) or re.search(r"\$\w*\$", text):
        return False
    if any(quote in text for quote in "'\"`") and ("\\" in text or "#" in text):
        return False
    plain = _without_strings(text)
    if plain is None:
        return False
    plain = plain.strip().removesuffix(";").replace("%%", " ")
    before, stack, seen, end = "", list[str](), 0, -1
    first = True
    for token in _TOKEN.finditer(plain):
        kind, written = token.lastgroup, token.group()
        if first:
            if written.lower() not in _VERBS:
                return False
            first = False
        if kind == "place":
            joined = token.start() == end and (before.isalnum() or before == "'")
            follows = plain[token.end() : token.end() + 1]
            if joined or follows.isalnum() or follows in ("_", "'"):
                return False
            if before not in _BEFORE and before not in _OPERATORS:
                return False
            if any(word not in _AROUND for word in stack):
                return False
            seen += 1
            before = "?"
        elif written == "(":
            stack.append(before if before.replace("_", "").replace(".", "").isalnum() else "")
            before = "("
        elif written == ")":
            if not stack:
                return False
            stack.pop()
            before = ")"
        elif written in (";", "%"):
            return False
        else:
            before = written.lower()
        end = token.end()
    return seen > 0 and not stack
