"""What a call may be given next to its sink argument without changing what that
argument means.

Each table is a list of what is known to be harmless. An option that is not on
it, one that Python or a library adds later included, keeps every reason from
being confirmed.
"""

from __future__ import annotations

import ast
from typing import Final

from .sinks import SUBPROCESS_CALLEES, Sink, SinkFamily
from .texts import Scope, fixed_text, fixed_texts

_PROCESS_FREE: Final = frozenset(
    {
        *("args", "shell", "capture_output", "check", "text", "timeout", "encoding", "errors"),
        *("universal_newlines", "stdout", "stderr", "bufsize", "close_fds", "pipesize"),
        *("start_new_session", "restore_signals", "creationflags", "umask"),
    }
)
"""Options of ``subprocess`` that say how a program is waited for and where its
output goes. ``shell`` is read by the checkers themselves."""

_PROCESS_FIXED: Final = frozenset({"cwd", "env", "input", "stdin"})
"""Options that hand the program something it reads or runs: a directory with
its files, its variables (``PATH`` among them), its input. Only a fixed value
is harmless. ``executable`` and ``preexec_fn`` are on neither list."""

_URL_FREE: Final = frozenset(
    {
        *("url", "params", "data", "json", "headers", "timeout", "verify", "cert", "files"),
        *("allow_redirects", "follow_redirects", "stream", "cookies", "auth", "content"),
        *("context", "cafile", "capath", "cadefault"),
    }
)
"""Options of a request that do not choose where it goes, as a proxy would."""

_OPEN_FREE: Final = frozenset(
    {"file", "mode", "buffering", "encoding", "errors", "newline", "closefd"}
)


def _is_none(value: ast.expr) -> bool:
    return isinstance(value, ast.Constant) and value.value is None


def _fixed(sink: Sink, name: str, value: ast.expr, scope: Scope | None) -> bool:
    if _is_none(value) or fixed_text(value, scope) is not None:
        return True
    if name == "env" and isinstance(value, ast.Dict):
        keys = [key for key in value.keys if key is not None]
        return (
            len(keys) == len(value.keys) and fixed_texts([*keys, *value.values], scope) is not None
        )
    return name == "stdin" and sink.names.library(value) == "subprocess.DEVNULL"


def runs_a_shell(sink: Sink) -> bool:
    """Whether the call at a process sink may hand its argument to a shell."""
    if sink.callee not in SUBPROCESS_CALLEES:
        return True
    for keyword in sink.call.keywords:
        if keyword.arg == "shell":
            value = keyword.value
            return not (isinstance(value, ast.Constant) and value.value is False)
    return False


def plain_call(sink: Sink, scope: Scope | None) -> bool:
    """Whether every other argument of the call at the sink is one of the
    harmless options for its family.

    ``subprocess``: one positional argument at most (the later ones are
    ``bufsize``, ``executable`` and more), and the options of the two tables
    above. ``os.system`` and ``os.popen``: the command alone. A request and
    ``open``: their own tables. The other families have no option that changes
    what the sink argument means, or their checker reads the arguments itself.
    """
    call = sink.call
    names = [keyword.arg for keyword in call.keywords]
    if None in names or any(isinstance(arg, ast.Starred) for arg in call.args):
        return False
    if sink.family is SinkFamily.PROCESS:
        if sink.callee not in SUBPROCESS_CALLEES:
            return len(call.args) + len(names) == 1
        return len(call.args) <= 1 and all(
            keyword.arg in _PROCESS_FREE
            or (keyword.arg in _PROCESS_FIXED and _fixed(sink, keyword.arg, keyword.value, scope))
            for keyword in call.keywords
        )
    if sink.family is SinkFamily.URL:
        return _URL_FREE.issuperset(names)
    if sink.family is SinkFamily.PATH and sink.callee.name == "open":
        return _OPEN_FREE.issuperset(names)
    return True
