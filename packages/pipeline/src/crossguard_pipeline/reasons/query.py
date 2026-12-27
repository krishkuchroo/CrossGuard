"""``parameterized_query``: the text of the query is fixed and its values are
bound by the driver (D-13)."""

from __future__ import annotations

import ast
from typing import Final

from .sinks import Sink
from .statement import placeholders
from .texts import fixed_text, scope_of

_NOT_BOUND: Final = frozenset(
    {
        *("getquoted", "__conform__", "register_adapter", "AsIs", "RawSQL", "Raw", "raw"),
        *(
            "encoders",
            "register_dumper",
            "SQL",
            "Identifier",
            "Composed",
            "literal_column",
            "UnsafeString",
        ),
    }
)
"""Names through which a value becomes part of the statement instead of being
bound. A file that mentions one gets no confirmation about a statement."""


def _is_data(value: ast.expr) -> bool:
    """Names, attributes and literals, and tuples, lists and dicts of these."""
    stack: list[ast.expr | None] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Tuple | ast.List):
            stack.extend(node.elts)
        elif isinstance(node, ast.Dict):
            stack.extend([*node.keys, *node.values])
        elif isinstance(node, ast.Attribute):
            stack.append(node.value)
        elif not isinstance(node, ast.Name | ast.Constant):
            return False
    return True


def statement_values(sink: Sink) -> int | None:
    """How many values the fixed statement at the sink leaves to the driver;
    None when it is not fixed, not of the shape ``statement`` accepts, or the
    file binds ``execute`` or mentions it in any other way than by calling it, since that
    may be an ``execute`` of its own, or a way to mark a value as SQL."""
    names = sink.names
    own = names.counts.get("execute", 0) or "execute" in names.uncalled
    if own or names.words & _NOT_BOUND:
        return None
    text = fixed_text(sink.argument, scope_of(sink))
    return placeholders(text) if isinstance(text, str) else None


def parameterized_query(sink: Sink) -> bool:
    """Whether the query at the sink is fixed text with its values handed over
    as a separate argument, where the driver binds them.

    Confirmed when the sink argument is a string built from literals alone, it
    is a statement of the accepted shape with at least one placeholder
    (``statement_values``), and the call has further arguments, each of which
    is a name, an attribute, a literal, or a tuple, list or dict of these. A
    call as a value, a starred and a ``**`` argument are refused. The rules
    that report a query fire on one that is put together, never on a plain
    literal, so what is asked here is whether any part of it can vary.

    Anchor: the sink is the scanner finding's own (``find_sink``), and the
    answer rests on the head file's ``ast`` alone. The pull request can change
    that file, and with it only whether fixed text stands there.

    Gaps, each with a strict expected-fail test, since one file is read: an
    object of another module whose ``execute`` formats its values in, and a
    value that another module marked as SQL.
    """
    values = [*sink.call.args[1:], *(keyword.value for keyword in sink.call.keywords)]
    if not values or any(keyword.arg is None for keyword in sink.call.keywords):
        return False
    return all(_is_data(value) for value in values) and bool(statement_values(sink))
