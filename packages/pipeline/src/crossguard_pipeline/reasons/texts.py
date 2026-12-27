"""The exact text an argument has, when it is built from literals (D-13).

Read from the head file's ``ast`` alone. The pull request writes that file, so
it decides what can be shown here; it cannot make an expression that reads a
parameter, a name of the module, a call or an attribute count as a literal.

The text is worked out and not only its form, because what a fixed text does
depends on what it says: a shell reads ``$C`` from its environment, and a
statement can put quotes round a placeholder.
"""

from __future__ import annotations

import ast
import re
import string
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from .bindings import LocalNames
from .sinks import Sink, local_names

MAX_DEPTH: Final = 200
"""An expression nested deeper than this has no text here."""

MAX_PARTS: Final = 2_000
"""Nor has one with more parts than this, each name counted as the parts of its
value every time it is read."""

MAX_TEXT: Final = 100_000
"""Nor one whose text is longer than this at any step."""

Text = str | bytes
_Value = str | bytes | int | float | None

_PERCENT: Final = re.compile(r"%(?:%|[-+ #0]{0,3}\d{0,3}(?:\.\d{0,3})?[sdifr])")
_FIELD: Final = re.compile(r"\d{0,3}|[A-Za-z_][A-Za-z0-9_]{0,50}")
_SPEC: Final = re.compile(
    r"(?:[^{}]?[<>=^])?[-+ ]?#?0?\d{0,3}[,_]?(?:\.\d{1,3})?[sdfFeEgGxXob%]?", re.DOTALL
)
"""What a format may ask for. A width has at most three digits, and the types
that turn a number into a character (``c``) are left out."""


class _NotFixed(Exception):
    """The expression is not built from literals, or is over a limit."""


@dataclass(frozen=True)
class Scope:
    """Where the names of an expression are looked up: the own names of the
    function the sink sits in, and the node the expression is evaluated at."""

    names: LocalNames
    at: ast.AST


def scope_of(sink: Sink) -> Scope | None:
    """The scope of the sink's arguments; None when the call does not sit in a
    function's own scope, or the file can reach a function's names from
    outside it (``sinks.local_names``). No name is read then."""
    if sink.function is None or not sink.direct:
        return None
    names = local_names(sink.names, sink.function)
    return None if names is None else Scope(names, sink.call)


class _Reader:
    """Works out one or more expressions under one limit on parts."""

    def __init__(self, scope: Scope | None) -> None:
        self._scope = scope
        self._parts = 0

    def value(self, node: ast.expr, at: ast.AST | None, depth: int = 0) -> _Value:
        self._parts += 1
        if depth > MAX_DEPTH or self._parts > MAX_PARTS:
            raise _NotFixed
        result = self._value(node, at, depth + 1)
        if isinstance(result, str | bytes) and len(result) > MAX_TEXT:
            raise _NotFixed
        return result

    def text(self, node: ast.expr, at: ast.AST | None, depth: int = 0) -> Text:
        result = self.value(node, at, depth)
        if not isinstance(result, str | bytes):
            raise _NotFixed
        return result

    def _value(self, node: ast.expr, at: ast.AST | None, depth: int) -> _Value:
        if isinstance(node, ast.Constant):
            if node.value is None or isinstance(node.value, str | bytes | int | float):
                return node.value
            raise _NotFixed
        if isinstance(node, ast.Name):
            found = None
            if self._scope is not None and at is not None:
                found = self._scope.names.bound(node.id, at)
            if found is None:
                raise _NotFixed
            return self.value(found.value, found.statement, depth)
        if isinstance(node, ast.BinOp):
            return self._joined(node, at, depth)
        if isinstance(node, ast.JoinedStr):
            return "".join(self._piece(piece, at, depth) for piece in node.values)
        if isinstance(node, ast.Call):
            return self._method(node, at, depth)
        raise _NotFixed

    def _joined(self, node: ast.BinOp, at: ast.AST | None, depth: int) -> Text:
        left = self.text(node.left, at, depth)
        if isinstance(node.op, ast.Add):
            right = self.text(node.right, at, depth)
            if isinstance(left, str) and isinstance(right, str):
                return left + right
            if isinstance(left, bytes) and isinstance(right, bytes):
                return left + right
            raise _NotFixed
        if not isinstance(node.op, ast.Mod) or not isinstance(left, str):
            raise _NotFixed
        if "%" in _PERCENT.sub("", left):
            raise _NotFixed
        operands = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        return left % tuple(self.value(operand, at, depth) for operand in operands)

    def _piece(self, node: ast.expr, at: ast.AST | None, depth: int) -> str:
        if not isinstance(node, ast.FormattedValue):
            found = self.text(node, at, depth)
            if not isinstance(found, str):
                raise _NotFixed
            return found
        value = self.value(node.value, at, depth)
        if node.conversion == ord("r"):
            value = repr(value)
        elif node.conversion == ord("s"):
            value = str(value)
        elif node.conversion != -1:
            raise _NotFixed
        spec = "" if node.format_spec is None else self.text(node.format_spec, at, depth)
        if not isinstance(spec, str) or not _SPEC.fullmatch(spec):
            raise _NotFixed
        return format(value, spec)

    def _method(self, node: ast.Call, at: ast.AST | None, depth: int) -> Text:
        """``format`` or ``join`` of a literal: its meaning cannot be rebound."""
        func = node.func
        if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Constant):
            raise _NotFixed
        own = func.value.value
        if not isinstance(own, str) or any(keyword.arg is None for keyword in node.keywords):
            raise _NotFixed
        if func.attr == "join" and len(node.args) == 1 and not node.keywords:
            (items,) = node.args
            if not isinstance(items, ast.List | ast.Tuple):
                raise _NotFixed
            parts = [self.text(item, at, depth) for item in items.elts]
            strings = [part for part in parts if isinstance(part, str)]
            if len(strings) != len(parts):
                raise _NotFixed
            return own.join(strings)
        if func.attr != "format":
            raise _NotFixed
        for _, field, spec, conversion in string.Formatter().parse(own):
            if field is None:
                continue
            if not _FIELD.fullmatch(field) or not _SPEC.fullmatch(spec or ""):
                raise _NotFixed
            if conversion not in (None, "s", "r"):
                raise _NotFixed
        args = [self.value(arg, at, depth) for arg in node.args]
        named = {k.arg: self.value(k.value, at, depth) for k in node.keywords if k.arg}
        return own.format(*args, **named)


def fixed_texts(exprs: Sequence[ast.expr], scope: Scope | None) -> tuple[Text, ...] | None:
    """The text of each expression, or None when one of them is not fixed.

    Fixed are a string or bytes literal, a concatenation, ``%`` on such a text
    with literals, ``.format`` and ``.join`` of a string literal, and an
    f-string, each of parts that are literals in the end. A name counts as the
    value of its one binding (``LocalNames.bound``), looked up from the
    statement it is read in, so each step goes to an earlier statement and the
    walk ends. A starred element, a ``**`` argument, any other call, an
    attribute, a subscript, a conditional expression, a name bound to a list,
    a parameter and a name of the module are not fixed. Neither is a format
    with a type or a width outside ``_PERCENT`` and ``_SPEC``.
    """
    reader = _Reader(scope)
    at = None if scope is None else scope.at
    try:
        return tuple(reader.text(expr, at) for expr in exprs)
    except (_NotFixed, TypeError, ValueError, IndexError, KeyError, OverflowError):
        return None


def fixed_text(expr: ast.expr, scope: Scope | None) -> Text | None:
    """The text of one expression, or None (``fixed_texts``)."""
    found = fixed_texts([expr], scope)
    return None if found is None else found[0]
