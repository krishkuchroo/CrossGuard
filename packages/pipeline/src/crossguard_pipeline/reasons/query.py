"""``parameterized_query``: the query is one literal and its values are passed
apart (D-13)."""

from __future__ import annotations

import ast

from .sinks import Sink


def parameterized_query(sink: Sink) -> bool:
    """Whether the query at the sink is a single string literal with its
    values handed over as a separate argument.

    Confirmed when the sink argument is one string literal (adjacent parts
    are one literal) and the call has a second positional argument or a
    keyword argument, with no starred and no ``**`` argument anywhere in the
    call. Nothing else is confirmed: an f-string, ``%``, ``.format`` and a
    concatenation are not, also when every part is a literal, and neither is a
    name bound to a literal, because the claim is about what stands at the
    sink. The placeholders of the literal are not read: a literal is fixed
    text whatever it holds, and what the driver does with the values is the
    driver's.

    Anchor: the sink is the scanner finding's own (``find_sink``), and the
    answer rests on the head file's ``ast`` alone. The pull request can change
    that file, and with it only whether a literal stands there.
    """
    argument = sink.argument
    if not isinstance(argument, ast.Constant) or not isinstance(argument.value, str):
        return False
    call = sink.call
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        return False
    if any(keyword.arg is None for keyword in call.keywords):
        return False
    return len(call.args) > 1 or bool(call.keywords)
