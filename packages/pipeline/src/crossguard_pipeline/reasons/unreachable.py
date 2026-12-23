"""``unreachable_branch``: the sink is under a branch whose test is a literal
that never lets it run (D-13)."""

from __future__ import annotations

import ast
from itertools import pairwise

from .sinks import Sink


def _literal_truth(test: ast.expr) -> bool | None:
    """Whether the test is a literal that is always true or always false; None
    for anything else. The test must be the constant node itself: a name, an
    attribute, a unary or boolean operation and a comparison are never read.
    ``bool`` is tested before number, since ``True`` is an ``int`` in Python."""
    if not isinstance(test, ast.Constant):
        return None
    value = test.value
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, int | float):
        return value != 0
    if isinstance(value, str):
        return None if value else False
    return None


def unreachable_branch(sink: Sink) -> bool:
    """Whether the sink can never run because of a literal test above it.

    Confirmed when some ``if``, ``while`` or conditional expression around the
    sink holds it in its body and has the literal ``False``, ``None``, ``""``
    or a zero as its test, or holds it in its ``else`` and has the literal
    ``True`` or a number that is not zero as its test. The sink may sit at any
    depth below that branch, also in a function or class defined there. A sink
    that is part of the test is in neither. ``DEBUG``, ``TYPE_CHECKING``,
    ``__debug__``, ``not True``, an empty tuple, a ``return`` before the sink
    and every other way a line may be dead are not read.

    Anchor: the sink is the scanner finding's own (``find_sink``), and the
    branch is read from the head file's ``ast``. The pull request can change
    that file, and with it only whether such a literal test stands above the
    sink.
    """
    chain = [*sink.parents, sink.call]
    for parent, child in pairwise(chain):
        if isinstance(parent, ast.If | ast.While):
            in_body = any(child is stmt for stmt in parent.body)
            in_else = any(child is stmt for stmt in parent.orelse)
        elif isinstance(parent, ast.IfExp):
            in_body = child is parent.body
            in_else = child is parent.orelse
        else:
            continue
        truth = _literal_truth(parent.test)
        if (in_body and truth is False) or (in_else and truth is True):
            return True
    return False
