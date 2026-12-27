"""``constant_input``: the whole sink argument is fixed text that does nothing
with a value from outside (D-13)."""

from __future__ import annotations

import ast

from .options import plain_call, runs_a_shell
from .query import parameterized_query
from .sinks import Sink, SinkFamily
from .texts import Text, fixed_text, fixed_texts, scope_of

_VALUES_ALONE = (
    ast.Expression,
    ast.Constant,
    ast.UnaryOp,
    ast.BinOp,
    ast.BoolOp,
    ast.Compare,
    ast.Tuple,
    ast.List,
    ast.Set,
    ast.Dict,
    ast.unaryop,
    ast.operator,
    ast.boolop,
    ast.cmpop,
    ast.expr_context,
)


def _reads_no_name(code: Text | None) -> bool:
    """Whether ``code`` is one Python expression of literals and operators.
    Code that reads a name can read what the caller put there, and a call or
    an attribute can do anything, so neither is harmless for being fixed."""
    if not isinstance(code, str):
        return False
    try:
        tree = ast.parse(code.strip(), mode="eval")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    return all(isinstance(node, _VALUES_ALONE) for node in ast.walk(tree))


def _expands(command: Text) -> bool:
    """Whether a shell would put something from its environment, or from
    another command, into ``command``."""
    text = command if isinstance(command, str) else command.decode("latin-1")
    return "$" in text or "`" in text


def constant_input(sink: Sink) -> bool:
    """Whether the sink argument is fixed text, and fixed text is harmless there.

    Fixed: ``texts.fixed_texts``, for the argument or, at a process or a path,
    for each element of a list or tuple literal. When the call sits in a
    function's own scope, a name may stand for the text that function binds it
    to exactly once, before the call, and so on through the names of that
    value. Every other argument of the call must be a harmless option
    (``options.plain_call``).

    What the text may be depends on the sink. A command for a shell holds no
    ``$`` and no backtick. Code is one expression without a name, a call or an
    attribute. YAML holds no ``!``, which names a type. A statement stands
    alone, or it leaves its values to the driver (``parameterized_query``).
    Bytes to unpickle are a program and never confirmed.

    Anchor: the sink is the scanner finding's own (``find_sink``); the proof
    is over the head file's ``ast``. The pull request can change that file, and
    with it only whether the argument is fixed text. A fixed text that is
    itself harmful is the author's own code and is not what the rule reports.
    """
    scope = scope_of(sink)
    argument = sink.argument
    if not plain_call(sink, scope):
        return False
    several = isinstance(argument, ast.List | ast.Tuple)
    texts = fixed_texts(argument.elts if several else [argument], scope)
    if texts is None:
        return False
    match sink.family:
        case SinkFamily.PROCESS:
            return not runs_a_shell(sink) or not any(_expands(text) for text in texts)
        case SinkFamily.CODE_EVAL:
            return not several and _reads_no_name(fixed_text(argument, scope))
        case SinkFamily.YAML:
            return not several and all(isinstance(t, str) and "!" not in t for t in texts)
        case SinkFamily.SQL:
            alone = len(sink.call.args) == 1 and not sink.call.keywords
            return not several and (alone or parameterized_query(sink))
        case SinkFamily.PATH | SinkFamily.URL:
            return not several
        case _:
            return False
