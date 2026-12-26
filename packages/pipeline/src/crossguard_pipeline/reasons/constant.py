"""``constant_input``: the whole sink argument is built from literals (D-13)."""

from __future__ import annotations

from .sinks import Sink, names_another_program
from .values import literal_form, scope_of


def constant_input(sink: Sink) -> bool:
    """Whether the sink argument is built from literals alone.

    Confirmed for an argument that is itself a literal form (``literal_form``):
    a string form, or a list or tuple literal of them. When the call sits in a
    function's own scope, a name in the argument, or the argument itself, may
    stand for the string form that function binds it to exactly once, before
    the call, and so on through the names of that value. A name bound to a
    list is not confirmed: a list can be changed in place between the binding
    and the call. A ``subprocess`` call that may run another program than its
    argv names is not confirmed.

    Anchor: the sink is the scanner finding's own (``find_sink``); the proof
    is over the head file's ``ast``. The pull request can change that file, and
    with it only whether the argument is a literal form.
    """
    if names_another_program(sink):
        return False
    return literal_form(sink.argument, scope_of(sink)) is not None
