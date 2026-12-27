"""``constant_input``: the whole sink argument is fixed text that uses nothing
from outside (D-13)."""

from __future__ import annotations

import ast
import re
from typing import Final

from .options import known_program, plain_call
from .query import statement_values
from .sinks import Sink, SinkFamily
from .texts import fixed_text, fixed_texts, scope_of

_COMMAND: Final = re.compile(r"[A-Za-z0-9 _./:=,+-]*")
"""The characters of a command a shell reads as they are. It has no variable,
pattern, home directory, quote, redirection or second command."""

_VALUES_ALONE: Final = (
    *(ast.Expression, ast.Constant, ast.UnaryOp, ast.BinOp, ast.BoolOp, ast.Compare),
    *(ast.unaryop, ast.operator, ast.boolop, ast.cmpop),
)


def _command(sink: Sink) -> bool:
    argument = sink.argument
    listed = isinstance(argument, ast.List | ast.Tuple)
    texts = fixed_texts(argument.elts if listed else [argument], scope_of(sink))
    if not texts or not all(isinstance(t, str) and _COMMAND.fullmatch(t) for t in texts):
        return False
    first = texts[0]
    return known_program(first if listed else str(first).partition(" ")[0])


def _reads_no_name(code: object) -> bool:
    """Whether ``code`` is one Python expression of literals and operators.
    Code that reads a name can read what the caller put there."""
    if not isinstance(code, str):
        return False
    try:
        tree = ast.parse(code.strip(), mode="eval")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    return all(isinstance(node, _VALUES_ALONE) for node in ast.walk(tree))


def constant_input(sink: Sink) -> bool:
    """Whether the sink argument is fixed text that uses nothing from outside.

    Fixed is what ``texts.fixed_text`` can work out: literals, also put
    together in steps under names of the function's own. Every other argument
    of the call is harmless (``options.plain_call``). And by the sink:

    * a command names a program of ``options.PROGRAMS`` and has only the
      characters of ``_COMMAND``, as one string or as each part of a list;
    * code is one expression without a name, a call or an attribute;
    * a statement has the shape ``statement`` accepts and no placeholder;
    * a path and an address may be any text.

    Bytes to unpickle and YAML are never confirmed: each can name what it runs.

    Anchor: the sink is the scanner finding's own (``find_sink``); the proof
    is over the head file's ``ast``. The pull request can change that file, and
    with it only whether the argument is such a text. A fixed text that is
    itself harmful is the author's own code and is not what the rule reports.
    """
    if not plain_call(sink):
        return False
    match sink.family:
        case SinkFamily.PROCESS:
            return _command(sink)
        case SinkFamily.CODE_EVAL:
            return _reads_no_name(fixed_text(sink.argument, scope_of(sink)))
        case SinkFamily.SQL:
            return statement_values(sink) == 0
        case SinkFamily.PATH | SinkFamily.URL:
            return fixed_text(sink.argument, scope_of(sink)) is not None
        case _:
            return False
