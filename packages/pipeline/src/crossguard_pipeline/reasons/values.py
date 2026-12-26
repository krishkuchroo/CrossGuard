"""What counts as built from literals (D-13).

Read from the head file's ``ast`` alone. The pull request writes that file, so
it decides what can be shown here; it cannot make an expression that reads a
parameter, a name of the module, a call or an attribute count as a literal.
"""

from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from .bindings import LocalNames
from .sinks import Sink

MAX_DEPTH: Final = 200
"""An expression nested deeper than this is not built from literals."""

MAX_PARTS: Final = 2_000
"""An expression with more parts than this, each name counted as the parts of
its value every time it is read, is not built from literals."""


class LiteralForm(StrEnum):
    TEXT = "text"
    """A string or bytes value: it cannot be changed after it is made."""
    SEQUENCE = "sequence"
    """A list or tuple literal of string forms, written at the place it is used."""


_Text = tuple[type[str] | type[bytes], ...]
_ANY_TEXT: Final[_Text] = (str, bytes)


def _is_text(node: ast.AST, text: _Text = _ANY_TEXT) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, text)


def _is_scalar(node: ast.AST) -> bool:
    if not isinstance(node, ast.Constant):
        return False
    return node.value is None or isinstance(node.value, str | bytes | bool | int | float)


def _parts(node: ast.expr) -> list[tuple[ast.expr, bool]] | None:
    """The sub-expressions that must be literals for ``node`` to be a string
    form, each with whether a number, ``True``, ``False`` or ``None`` will do
    there (an operand of a format); None when ``node`` is no such form."""
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Add):
            return [(node.left, False), (node.right, False)]
        if isinstance(node.op, ast.Mod):
            right = node.right
            operands = right.elts if isinstance(right, ast.Tuple) else [right]
            return [(node.left, False), *((operand, True) for operand in operands)]
        return None
    if isinstance(node, ast.JoinedStr):
        parts: list[tuple[ast.expr, bool]] = []
        for value in node.values:
            if isinstance(value, ast.FormattedValue):
                parts.append((value.value, True))
                if value.format_spec is not None:
                    parts.append((value.format_spec, False))
            else:
                parts.append((value, False))
        return parts
    if isinstance(node, ast.Call):
        func = node.func
        # Only a method of a literal: its meaning cannot be rebound.
        if not isinstance(func, ast.Attribute) or not _is_text(func.value):
            return None
        if func.attr == "format":
            if any(keyword.arg is None for keyword in node.keywords):
                return None
            return [*((a, True) for a in node.args), *((k.value, True) for k in node.keywords)]
        if func.attr == "join" and len(node.args) == 1 and not node.keywords:
            (items,) = node.args
            if isinstance(items, ast.List | ast.Tuple):
                return [(item, False) for item in items.elts]
        return None
    return None


@dataclass(frozen=True)
class Scope:
    """Where the names of an expression are looked up: the own names of the
    function the sink sits in, and the node the expression is evaluated at."""

    names: LocalNames
    at: ast.AST


def scope_of(sink: Sink) -> Scope | None:
    """The scope of the sink argument; None when the call does not sit in a
    function's own scope, and then no name is read."""
    if sink.function is None or not sink.direct:
        return None
    return Scope(LocalNames(sink.function, sink.names.parents), sink.call)


def _text(roots: Sequence[ast.expr], scope: Scope | None, text: _Text) -> bool:
    """Whether each of ``roots`` is a string form (``literal_form``).

    A name counts as the value of its one binding, looked up from the
    statement it is read in, so each step goes to an earlier statement and the
    walk ends. The limit on parts is one for all roots together."""
    start = None if scope is None else scope.at
    stack: list[tuple[ast.expr, bool, int, ast.AST | None]] = [
        (root, False, 0, start) for root in roots
    ]
    parts_seen = 0
    while stack:
        node, scalar, depth, at = stack.pop()
        parts_seen += 1
        if depth > MAX_DEPTH or parts_seen > MAX_PARTS:
            return False
        if isinstance(node, ast.Constant):
            if not (_is_scalar(node) if scalar else _is_text(node, text)):
                return False
            continue
        if isinstance(node, ast.Name):
            bound = None if scope is None or at is None else scope.names.bound(node.id, at)
            if bound is None:
                return False
            stack.append((bound.value, scalar, depth + 1, bound.statement))
            continue
        parts = _parts(node)
        if parts is None:
            return False
        stack.extend((part, allowed, depth + 1, at) for part, allowed in parts)
    return True


def literal_form(
    expr: ast.expr, scope: Scope | None = None, *, text: _Text = _ANY_TEXT
) -> LiteralForm | None:
    """Which literal form ``expr`` is, or None.

    A string form is a string or bytes literal, a concatenation of string
    forms, ``%`` on a string form with a literal or a tuple of literals,
    ``.format`` on a literal with literal arguments, an f-string whose values
    are literals, and ``.join`` of a literal over a list or tuple literal of
    string forms. A sequence is a list or tuple literal of string forms. A
    starred element, a ``**`` argument, any other call, an attribute, a
    subscript and a conditional expression are none of these.

    With ``scope``, a name in any of these places counts as the value it is
    bound to when ``LocalNames.bound`` gives one and that value is a literal or
    a string form itself. Such a value cannot be changed after it is made; a
    name bound to a list can, and is none of these. Without ``scope``, and for
    a parameter, a name of the module or a name bound twice, a name is none.
    ``text`` says which literals are text: strings and bytes, or strings alone.
    """
    if isinstance(expr, ast.List | ast.Tuple):
        return LiteralForm.SEQUENCE if _text(expr.elts, scope, text) else None
    return LiteralForm.TEXT if _text([expr], scope, text) else None
