"""``parameterized_query``: the text of the query is fixed and its values are
bound by the driver (D-13)."""

from __future__ import annotations

import ast
from typing import Final

from .sinks import Sink
from .statement import binds_values
from .texts import Scope, fixed_text, scope_of

_NOT_BOUND: Final = frozenset(
    {
        *("AsIs", "RawSQL", "SQL", "Identifier", "Composed", "Raw", "raw", "text"),
        *("literal_column", "literal", "Literal", "UnsafeString", "mark_safe"),
    }
)
"""Names of wrappers that a driver or a library puts into the statement as they
are. The list cannot be complete."""

_NEVER_BOUND: Final = frozenset({"AsIs", "RawSQL", "register_adapter"})
"""Of these a mention anywhere in the file is enough to refuse."""


def _calls_a_wrapper(value: ast.expr, scope: Scope | None) -> bool:
    """Whether a value is, or holds, a call of a wrapper that is not bound,
    here or where the function binds a name in it."""
    stack: list[tuple[ast.AST, bool]] = [(value, True)]
    while stack:
        node, follow = stack.pop()
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in _NOT_BOUND:
                return True
            if isinstance(func, ast.Name) and func.id in _NOT_BOUND:
                return True
        if follow and isinstance(node, ast.Name) and scope is not None:
            found = scope.names.bound(node.id, scope.at)
            if found is not None:
                stack.append((found.value, False))
        stack.extend((child, follow) for child in ast.iter_child_nodes(node))
    return False


def parameterized_query(sink: Sink) -> bool:
    """Whether the query at the sink is fixed text with its values handed over
    as a separate argument, where the driver binds them.

    Confirmed when the sink argument is a string built from literals alone
    (``texts.fixed_text``, names of the function's own scope included), the
    call has a second positional argument or a keyword argument, with no
    starred and no ``**`` argument anywhere in the call, and the text is a
    statement whose placeholders stand where a value is bound
    (``statement.binds_values``). The rules that report a query fire on one
    that is put together, never on a plain literal, so what is asked here is
    whether any part it is put together from can vary. A query of bytes is
    refused, and so is a value a wrapper marks as SQL, and a file that defines
    a function ``execute`` of its own.

    Anchor: the sink is the scanner finding's own (``find_sink``), and the
    answer rests on the head file's ``ast`` alone. The pull request can change
    that file, and with it only whether fixed text stands there.

    Gaps, each with a strict expected-fail test: an object of another module
    whose ``execute`` formats its values in, and a value another module wrapped.
    """
    call = sink.call
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        return False
    if any(keyword.arg is None for keyword in call.keywords):
        return False
    if len(call.args) < 2 and not call.keywords:
        return False
    if sink.names.words & _NEVER_BOUND or sink.names.counts.get(sink.callee.name, 0):
        return False
    scope = scope_of(sink)
    values = [*call.args[1:], *(keyword.value for keyword in call.keywords)]
    if any(_calls_a_wrapper(value, scope) for value in values):
        return False
    text = fixed_text(sink.argument, scope)
    return isinstance(text, str) and binds_values(text)
