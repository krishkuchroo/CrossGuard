"""``safe_api_variant``: the call is the variant of its library that does not
do what the rule reports (D-13)."""

from __future__ import annotations

import ast
from typing import Final

from ..conformance.pytree import PythonTree
from .options import known_program, plain_call, runs_a_shell
from .outcome import ReasonDetail
from .sinks import SUBPROCESS_CALLEES, Sink, SinkFamily

YAML_LOADERS: Final = frozenset({"yaml.SafeLoader", "yaml.CSafeLoader"})
YAML_LOAD: Final = "yaml.load"
_LOADER_WORDS: Final = (
    b"add_constructor",
    b"add_multi_constructor",
    b"yaml_constructors",
    b"yaml_multi_constructors",
    b"yaml_loader",
    b"YAMLObject",
)
"""What registers a constructor on a loader. One file of the head tree that
holds one is enough to make every ``SafeLoader`` of the run another loader."""


def _argv(sink: Sink) -> bool:
    argument = sink.argument
    if not isinstance(argument, ast.List | ast.Tuple) or not argument.elts:
        return False
    if any(isinstance(element, ast.Starred) for element in argument.elts):
        return False
    program = argument.elts[0]
    if not isinstance(program, ast.Constant) or not known_program(program.value):
        return False
    return plain_call(sink) and not runs_a_shell(sink)


def _loader(sink: Sink) -> bool:
    call = sink.call
    given = [keyword.value for keyword in call.keywords if keyword.arg == "Loader"]
    if len(call.args) > 2 or any(isinstance(arg, ast.Starred) for arg in call.args):
        return False
    if len(call.args) == 2:
        given.append(call.args[1])
    if len(given) != 1:
        return False
    return sink.names.library(given[0]) in YAML_LOADERS


def _registers_a_constructor(head: PythonTree) -> bool:
    """Whether any file of the head tree mentions a way to add a constructor
    to a loader, or cannot be read."""
    for file in head.files:
        source = head.source(file)
        if source is None or any(word in source for word in _LOADER_WORDS):
            return True
    return False


def safe_api_variant(sink: Sink, head: PythonTree | None) -> ReasonDetail | None:
    """None when the call at the sink is the confirmed variant, else why not.

    Process execution, for the five ``subprocess`` callees only: the argv is a
    list or tuple literal with no starred element whose first element is a
    program of ``options.PROGRAMS``, every other argument is harmless
    (``options.plain_call``), and ``shell`` is absent or the literal ``False``.
    ``os.system`` and ``os.popen`` always run a shell and have no such variant.

    YAML, for ``yaml.load`` only: the loader is given exactly once, by the
    keyword ``Loader`` or as the second positional argument, and it is the
    library's own ``yaml.SafeLoader`` or ``yaml.CSafeLoader`` through the
    file's one import of that name, and no file of the head tree mentions a way
    to add a constructor to a loader. A class of the same name defined or
    imported from anywhere else is refused. Of "YAML and similar" (D-13) this
    is YAML: no other rule of the sink table has a documented variant that a
    finding can sit on.

    Anchors: the sink is the scanner finding's own (``find_sink``). The
    library is recognised by the file's one import of its name
    (``ModuleNames``) and by the absence of any module of that name in the
    head tree, since a file ``subprocess.py`` or ``yaml.py`` in the checkout
    can stand in for the library; without a head tree the answer is
    ``no-tree``. The pull request writes the head tree and the file, and so
    can only take the confirmed form away.

    Gap, with a strict expected-fail test: a library changed by another module,
    or shadowed by a module that is not a ``.py`` file, is still taken for the
    library.
    """
    if sink.family is SinkFamily.PROCESS:
        if sink.callee not in SUBPROCESS_CALLEES:
            return ReasonDetail.REASON_NOT_FOR_THIS_SINK
        library, holds = "subprocess", _argv
    elif sink.family is SinkFamily.YAML:
        if sink.callee.name != YAML_LOAD:
            return ReasonDetail.REASON_NOT_FOR_THIS_SINK
        library, holds = "yaml", _loader
    else:
        return ReasonDetail.REASON_NOT_FOR_THIS_SINK
    if head is None:
        return ReasonDetail.NO_TREE
    if head.modules_for((library,)):
        return ReasonDetail.CANNOT_CONFIRM
    if library == "yaml" and _registers_a_constructor(head):
        return ReasonDetail.CANNOT_CONFIRM
    return None if holds(sink) else ReasonDetail.CANNOT_CONFIRM
