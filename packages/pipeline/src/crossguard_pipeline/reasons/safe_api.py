"""``safe_api_variant``: the call is the variant of its library that does not
do what the rule reports (D-13)."""

from __future__ import annotations

import ast
import re
from typing import Final

from ..conformance.pytree import PythonTree
from .options import plain_call, runs_a_shell
from .outcome import ReasonDetail
from .sinks import SUBPROCESS_CALLEES, Sink, SinkFamily
from .texts import scope_of

REFUSED_PROGRAMS: Final = frozenset(
    {
        # shells
        *("sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "ash", "busybox"),
        *("cmd", "powershell", "pwsh"),
        # launchers: they run the program their arguments name
        *("env", "sudo", "doas", "nice", "nohup", "timeout", "xargs", "ssh", "osascript"),
        *("su", "runuser", "pkexec", "setsid", "setpriv", "stdbuf", "ionice", "chrt", "taskset"),
        *("chroot", "unshare", "nsenter", "flock", "parallel", "watch", "script", "time"),
        *("strace", "ltrace", "gdb", "start-stop-daemon", "systemd-run", "firejail", "bwrap"),
        *("docker", "podman", "nerdctl", "kubectl", "lxc-attach", "tmux", "screen", "at", "batch"),
        *("uv", "uvx", "pipx", "poetry", "pdm", "hatch", "conda", "tox", "nox", "npx", "npm"),
        *("pnpm", "yarn", "make", "just", "command", "exec", "eval", "source", "expect"),
        # interpreters: they run code handed to them as an argument
        *("perl", "ruby", "node", "nodejs", "php", "deno", "bun", "lua", "luajit", "tclsh"),
        *("awk", "gawk", "mawk", "nawk", "sed", "rscript", "r", "julia", "java", "groovy"),
        *("scala", "go", "cargo", "dotnet", "vi", "vim", "nvim", "ex", "ed", "emacs"),
    }
)
"""Programs an argv may not start with. D-13 names shells; launchers and
interpreters are refused as well, because ``["env", "sh", "-c", cmd]`` and
``["python3", "-c", code]`` hand their arguments to a shell or run them as
code just the same, and refusing them takes one constant."""
REFUSED_PREFIXES: Final = ("python", "pypy")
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
    if _refused(program.value) or not plain_call(sink, scope_of(sink)):
        return False
    return not runs_a_shell(sink)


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
    string literal that is not a refused program (``REFUSED_PROGRAMS``), every
    other argument is a harmless option (``options.plain_call``: no
    ``executable``, no ``preexec_fn``, no ``env`` or ``cwd`` from outside), and
    its ``shell`` keyword is absent or the literal ``False``. ``os.system`` and
    ``os.popen`` always run a shell and have no such variant.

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

    Gaps, each with a strict expected-fail test: a program that runs one of
    its arguments as a command (``find -exec``, ``git -c``) is not on the
    refused list; a library changed by another module, or shadowed by a module
    that is not a ``.py`` file, is still taken for the library.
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
