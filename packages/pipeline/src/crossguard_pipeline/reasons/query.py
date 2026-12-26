"""``parameterized_query``: the text of the query is fixed and its values are
passed apart (D-13)."""

from __future__ import annotations

import ast

from .sinks import Sink
from .values import LiteralForm, literal_form, scope_of


def parameterized_query(sink: Sink) -> bool:
    """Whether the query at the sink is fixed text with its values handed over
    as a separate argument.

    Confirmed when the sink argument is a string form built from literals
    alone (``literal_form``, names of the function's own scope included, as
    for ``constant_input``), and the call has a second positional argument or
    a keyword argument, with no starred and no ``**`` argument anywhere in the
    call. The rules that report a query fire on one that is put together, never
    on a plain literal, so what is asked here is whether any part it is put
    together from can vary. A parameter, a call, a name of the module and
    anything else that is not a literal in the end is refused, and so is a
    query of bytes. The placeholders of the text are not read: fixed text is
    fixed whatever it holds, and what the driver does with the values is the
    driver's.

    Anchor: the sink is the scanner finding's own (``find_sink``), and the
    answer rests on the head file's ``ast`` alone. The pull request can change
    that file, and with it only whether fixed text stands there.
    """
    call = sink.call
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        return False
    if any(keyword.arg is None for keyword in call.keywords):
        return False
    if len(call.args) < 2 and not call.keywords:
        return False
    return literal_form(sink.argument, scope_of(sink), text=(str,)) is LiteralForm.TEXT
