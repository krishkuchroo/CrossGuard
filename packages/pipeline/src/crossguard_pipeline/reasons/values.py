"""What counts as built from literals, and the one-binding rule of a function
(D-13).

Both are read from the head file's ``ast`` alone. The pull request writes that
file, so it decides what can be shown here; it cannot make an expression that
reads a name, a call or an attribute count as a literal.
"""

from __future__ import annotations

import ast
from enum import StrEnum
from typing import Final

from .sinks import FunctionNode, bound_names, renamed_in_a_class

MAX_DEPTH: Final = 200
"""An expression nested deeper than this is not built from literals."""


class LiteralForm(StrEnum):
    TEXT = "text"
    """A string or bytes value: it cannot be changed after it is made."""
    SEQUENCE = "sequence"
    """A list or tuple literal of string forms, written at the place it is used."""


def _is_text(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str | bytes)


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


def _text(root: ast.expr) -> bool:
    stack: list[tuple[ast.expr, bool, int]] = [(root, False, 0)]
    while stack:
        node, scalar, depth = stack.pop()
        if depth > MAX_DEPTH:
            return False
        if isinstance(node, ast.Constant):
            if not (_is_scalar(node) if scalar else _is_text(node)):
                return False
            continue
        parts = _parts(node)
        if parts is None:
            return False
        stack.extend((part, allowed, depth + 1) for part, allowed in parts)
    return True


def literal_form(expr: ast.expr) -> LiteralForm | None:
    """Which literal form ``expr`` is, or None.

    A string form is a string or bytes literal, a concatenation of string
    forms, ``%`` on a string form with a literal or a tuple of literals,
    ``.format`` on a literal with literal arguments, an f-string whose values
    are literals, and ``.join`` of a literal over a list or tuple literal of
    string forms. A sequence is a list or tuple literal of string forms. A
    starred element, a ``**`` argument, a name, any other call, an attribute, a
    subscript and a conditional expression are none of these.
    """
    if isinstance(expr, ast.List | ast.Tuple):
        return LiteralForm.SEQUENCE if all(_text(item) for item in expr.elts) else None
    return LiteralForm.TEXT if _text(expr) else None


def built_from_literals(expr: ast.expr) -> bool:
    return literal_form(expr) is not None


def _assigned(stmt: ast.stmt, name: str) -> ast.expr | None:
    if isinstance(stmt, ast.Assign):
        if len(stmt.targets) == 1:
            (target,) = stmt.targets
            if isinstance(target, ast.Name) and target.id == name:
                return stmt.value
    elif (
        isinstance(stmt, ast.AnnAssign)
        and isinstance(stmt.target, ast.Name)
        and stmt.target.id == name
    ):
        return stmt.value
    return None


def single_binding(
    function: FunctionNode, name: str, statement: ast.stmt | None
) -> ast.expr | None:
    """The value ``name`` has at ``statement``, a statement of ``function``'s
    body, when that can be read off the function: the whole function binds the
    name exactly once, by ``name = value`` or ``name: T = value`` directly in
    its body, in a statement before ``statement``. None otherwise.

    Every binding in the function counts, whatever scope it is in: a
    parameter, a second assignment, ``+=``, a loop, comprehension, ``with``,
    ``except`` or ``match`` target, a walrus, an import, a nested definition,
    a ``del``, a store into an attribute or item of the name, and a ``global``
    or ``nonlocal`` declaration, nested functions included. That is stricter
    than Python's scoping and errs toward None. A name Python may rename in a
    class body is never read.
    """
    if statement is None or renamed_in_a_class(name):
        return None
    count = 0
    stack: list[ast.AST] = list(ast.iter_child_nodes(function))
    while stack:
        node = stack.pop()
        count += sum(1 for bound in bound_names(node) if bound == name)
        if count > 1:
            return None
        stack.extend(ast.iter_child_nodes(node))
    if count != 1:
        return None
    for stmt in function.body:
        if stmt is statement:
            return None
        value = _assigned(stmt, name)
        if value is not None:
            return value
    return None


def loads_of(function: FunctionNode, name: str) -> int:
    """How often the function reads ``name``, in any scope inside it."""
    count = 0
    stack: list[ast.AST] = list(ast.iter_child_nodes(function))
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, ast.Load):
            count += 1
        stack.extend(ast.iter_child_nodes(node))
    return count
