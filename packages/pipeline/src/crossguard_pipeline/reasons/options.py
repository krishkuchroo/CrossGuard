"""What a call may be given next to its sink argument, and which programs a
command may name. Both are short lists of what is known to be harmless;
everything else keeps a reason from being confirmed."""

from __future__ import annotations

import ast
from typing import Final

from .sinks import SUBPROCESS_CALLEES, Sink, SinkFamily

PROGRAMS: Final = frozenset(
    {
        *("ls", "echo", "printf", "wc", "stat", "du", "df", "basename", "dirname", "realpath"),
        *("readlink", "sha256sum", "whoami", "uname", "pwd", "true", "false"),
    }
)
"""Programs that run, load, fetch and write nothing an argument could name, and
do not show what is in a file, as ``cat`` and ``grep`` do. ``git``, ``tar``,
``find``, ``sort`` and every interpreter run or write what they are told."""

_DIRECTORIES: Final = ("", "/bin/", "/usr/bin/")

_ANY_VALUE: Final = {
    SinkFamily.PROCESS: frozenset({"args", "timeout", "stdout", "stderr"}),
    SinkFamily.URL: frozenset({"url", "params", "data", "json", "timeout"}),
}
"""The options that may have any value. Every other one has to be a literal."""


def known_program(name: object) -> bool:
    """Whether ``name`` is a program of the list, bare or in a system directory."""
    return isinstance(name, str) and any(
        name.startswith(directory) and name[len(directory) :] in PROGRAMS
        for directory in _DIRECTORIES
    )


def runs_a_shell(sink: Sink) -> bool:
    """Whether the call at a process sink may hand its argument to a shell."""
    if sink.callee not in SUBPROCESS_CALLEES:
        return True
    given = [keyword.value for keyword in sink.call.keywords if keyword.arg == "shell"]
    return any(not isinstance(v, ast.Constant) or v.value is not False for v in given)


def plain_call(sink: Sink) -> bool:
    """Whether every other argument of the call at the sink is harmless: an
    option of ``_ANY_VALUE``, or a literal.

    At a process sink the command is the only positional argument, since the
    third can name another program, ``stdin`` may be ``subprocess.DEVNULL``,
    and ``executable`` is refused whatever it is.
    """
    process = sink.family is SinkFamily.PROCESS
    keywords = sink.call.keywords
    if process and len(sink.call.args) > 1:
        return False
    others = [arg for arg in sink.call.args if arg is not sink.argument]
    for keyword in keywords:
        if keyword.arg is None or keyword.arg == "executable":
            return False
        if keyword.value is sink.argument or keyword.arg in _ANY_VALUE.get(sink.family, ()):
            continue
        library = sink.names.library(keyword.value) if process and keyword.arg == "stdin" else None
        if library == "subprocess.DEVNULL":
            continue
        others.append(keyword.value)
    return all(isinstance(other, ast.Constant) for other in others)
