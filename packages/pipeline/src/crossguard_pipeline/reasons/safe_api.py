"""``safe_api_variant``: the call is the variant of its library that does not
do what the rule reports (D-13)."""

from __future__ import annotations

import ast
import re
from typing import Final

from ..conformance.pytree import PythonTree
from .outcome import ReasonDetail
from .sinks import SUBPROCESS_CALLEES, Sink, SinkFamily, names_another_program

REFUSED_PROGRAMS: Final = frozenset(
    {
        # shells
        *("sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "ash", "busybox"),
        *("cmd", "powershell", "pwsh"),
        # launchers: they run the program their arguments name
        *("env", "sudo", "doas", "nice", "nohup", "timeout", "xargs", "ssh", "osascript"),
        # interpreters: they run code handed to them as an argument
        *("perl", "ruby", "node", "nodejs", "php"),
    }
)
"""Programs an argv may not start with. D-13 names shells; launchers and
interpreters are refused as well, because ``["env", "sh", "-c", cmd]`` and
``["python3", "-c", code]`` hand their arguments to a shell or run them as
code just the same, and refusing them takes one constant."""
REFUSED_PREFIXES: Final = ("python", "pypy")
YAML_LOADERS: Final = frozenset({"yaml.SafeLoader", "yaml.CSafeLoader"})
YAML_LOAD: Final = "yaml.load"

_SEPARATORS: Final = re.compile(r"[/\\]")
_VERSION: Final = re.compile(r"[\d.\-]+$")


def _refused(program: str) -> bool:
    """Whether an argv may not start with ``program``: its base name, in
    lower case and without ``.exe``, is on the refused list, with or without
    a trailing version (``zsh-5.9``, ``perl5.36.0``), or starts like a Python
    interpreter. An empty name is refused, and so is a ``.bat`` or ``.cmd``
    file, which Windows runs through its shell."""
    base = _SEPARATORS.split(program.strip())[-1].lower().removesuffix(".exe")
    plain = _VERSION.sub("", base)
    if not plain or base.endswith((".bat", ".cmd")):
        return True
    return bool({base, plain} & REFUSED_PROGRAMS) or base.startswith(REFUSED_PREFIXES)


def _argv(sink: Sink) -> bool:
    argument = sink.argument
    if not isinstance(argument, ast.List | ast.Tuple) or not argument.elts:
        return False
    if any(isinstance(element, ast.Starred) for element in argument.elts):
        return False
    program = argument.elts[0]
    if not isinstance(program, ast.Constant) or not isinstance(program.value, str):
        return False
    if _refused(program.value) or names_another_program(sink):
        return False
    for keyword in sink.call.keywords:
        if keyword.arg is None:
            return False
        if keyword.arg == "shell":
            value = keyword.value
            if not isinstance(value, ast.Constant) or value.value is not False:
                return False
    return True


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


def safe_api_variant(sink: Sink, head: PythonTree | None) -> ReasonDetail | None:
    """None when the call at the sink is the confirmed variant, else why not.

    Process execution, for the five ``subprocess`` callees only: the argv is a
    list or tuple literal with no starred element whose first element is a
    string literal that is not a refused program (``REFUSED_PROGRAMS``), the
    call has no ``executable`` keyword, no positional argument after the argv
    and no ``**`` argument, and its ``shell`` keyword is absent or the literal
    ``False``. ``os.system`` and ``os.popen`` always run a shell and have no
    such variant.

    YAML, for ``yaml.load`` only: the loader is given exactly once, by the
    keyword ``Loader`` or as the second positional argument, and it is the
    library's own ``yaml.SafeLoader`` or ``yaml.CSafeLoader`` through the
    file's one import of that name. A class of the same name defined or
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

    Gaps, each with a strict expected-fail test: a program that runs one of
    its arguments as a command (``find -exec``, ``git -c``) is not on the
    refused list; a library name rebound without a binding statement, or
    shadowed by a module that is not a ``.py`` file, is still taken for the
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
    return None if holds(sink) else ReasonDetail.CANNOT_CONFIRM
