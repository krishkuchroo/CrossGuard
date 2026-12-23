"""``constant_input``: the whole sink argument is built from literals (D-13)."""

from __future__ import annotations

import ast

from .sinks import Sink, names_another_program
from .values import LiteralForm, literal_form, single_binding


def constant_input(sink: Sink) -> bool:
    """Whether the sink argument is built from literals alone.

    Confirmed for an argument that is itself a literal form (``literal_form``:
    a string form, or a list or tuple literal of them), and for a name when the
    call sits in a function's own scope and that function binds the name
    exactly once, before the call, to a string form (``single_binding``). A
    name bound to a list is not confirmed: a list can be changed in place
    between the binding and the call. A ``subprocess`` call that may run
    another program than its argv names is not confirmed.

    Anchor: the sink is the scanner finding's own (``find_sink``); the proof
    is over the head file's ``ast``. The pull request can change that file, and
    with it only whether the argument is a literal form.
    """
    if names_another_program(sink):
        return False
    argument = sink.argument
    if literal_form(argument) is not None:
        return True
    if not isinstance(argument, ast.Name) or sink.function is None or not sink.direct:
        return False
    value = single_binding(sink.function, argument.id, sink.statement)
    return value is not None and literal_form(value) is LiteralForm.TEXT
