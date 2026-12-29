"""Outside content, harmless commands, and what makes two commands the same.

Once a session has read something from outside, a person is asked before a shell command that is
not harmless. This module holds the three questions behind that rule: does a call bring outside
content in, does a command need no question, and is it the command a person already approved.
"""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import stat
from collections.abc import Mapping, Sequence

from pydantic import JsonValue

from crossguard_contracts import ArgLabel, PolicyInput, PolicySource, canonical_json

from .labels import MCP_PREFIX, SHELL_OPERATOR_MARKERS, is_inside
from .taint_store import FOREIGN_ROOT_SESSION, NO_ROOT_SESSION, STORE_MISSING, STORE_UNREADABLE

OUTSIDE_PREFIX = "outside."
OUTSIDE_RESUMED = "outside.resumed"
_BY_LABEL: Mapping[ArgLabel, str] = {
    ArgLabel.WEB_FETCH: "outside.web_fetch",
    ArgLabel.ISSUE_OR_PR_VIEW: "outside.issue_or_pr_view",
    ArgLabel.MCP_CALL: "outside.mcp_call",
}
_FETCH_TOOL = "git_fetch"
OWN_TOOL_PREFIX = f"{MCP_PREFIX}crossguard__"
"""The hook's name of a tool of the harness's proxy begins with this."""

_UNKNOWN = frozenset({STORE_MISSING, STORE_UNREADABLE, NO_ROOT_SESSION, FOREIGN_ROOT_SESSION})
"""Labels that say that the record of the session is not whole: outside content is assumed."""


def outside_labels(request: PolicyInput) -> frozenset[str]:
    """What this call brings in when it goes on. The caller leaves out a call that is denied.

    A call to a tool of the proxy is decided twice, and only the second time, right before the
    server is contacted, is it known that the call goes on: the hook's request counts for nothing.
    The tools of the proxy that answer with texts of its own (``git_push``, ``open_pull_request``,
    ``get_decision``) bring nothing in. ``git_fetch`` does: other people wrote the commits.
    """
    if request.source is PolicySource.HOOK and request.tool.startswith(OWN_TOOL_PREFIX):
        return frozenset()
    found = {_BY_LABEL[label] for label in request.arg_labels if label in _BY_LABEL}
    if request.source is PolicySource.PROXY and request.tool == _FETCH_TOOL:
        found.add("outside.git_fetch")
    return frozenset(found)


def outside_read(session_labels: frozenset[str]) -> tuple[str, ...]:
    """The kinds of outside content among the labels of a session, in a fixed order."""
    found = {label for label in session_labels if label.startswith(OUTSIDE_PREFIX)}
    if _UNKNOWN & session_labels:
        found.add("outside.unknown")
    return tuple(sorted(found))


def outside_of_earlier(labels: frozenset[str] | None) -> frozenset[str]:
    """What an earlier session of the same conversation had read, by the record it left.

    A record without the outside labels that names such a call all the same is from an older
    version, or the call was denied; the two look alike, so it counts.
    """
    if labels is None:
        return frozenset({OUTSIDE_RESUMED})
    found = frozenset(outside_read(labels))
    return found or frozenset({OUTSIDE_RESUMED} if labels & {*_BY_LABEL} else ())


# -- harmless commands -------------------------------------------------------------------------

# A token of these characters means to every shell what it says: nothing in it is expanded into a
# command, a variable or a list of files.
_PLAIN_TOKEN = re.compile(r"[A-Za-z0-9_@%+=:,./~^-]+")
_ANY_ARGUMENT = frozenset({"ls", "pwd", "echo", "true"})
_COMMON = r"--no-color|--stat|--shortstat|--numstat|--name-only|--name-status|--summary|-p"
_GIT_OPTIONS: Mapping[str, re.Pattern[str]] = {
    "status": re.compile(
        r"-s|-b|-sb|--short|--branch|--long|--porcelain(=v?[12])?|-u(no|normal|all)?"
        r"|--untracked-files(=(no|normal|all))?|--ignored"
    ),
    "diff": re.compile(
        _COMMON + r"|--cached|--staged|--check|--quiet|--exit-code|--word-diff|-w|-b|-M|-U[0-9]+"
    ),
    "log": re.compile(
        _COMMON + r"|--oneline|--graph|--all|--decorate|--no-merges|--merges|--reverse|--follow"
        r"|--first-parent|--abbrev-commit|-n|-n?[0-9]+|--max-count=[0-9]+"
    ),
    "branch": re.compile(r"-a|-r|-v|-vv|--all|--remotes|--verbose|--list|--show-current"),
}
"""The options of each git command that only look. Another option may write a file
(``--output``), run a program (``--ext-diff``) or delete a branch (``-D``)."""


def command_is_harmless(command: str, *, cwd: str, workspace_root: str) -> bool:
    """Whether the whole command only looks, and runs nothing that a file of the project names.

    Tests and linters are not here: they run code and settings of the project, which the session
    can write. ``git add`` and ``git commit`` neither: they change something, and a commit runs
    hooks that may lead into the project.
    """
    if any(marker in command for marker in SHELL_OPERATOR_MARKERS):
        return False
    try:
        argv = shlex.split(command)
    except ValueError:
        return False
    if not argv or any(_PLAIN_TOKEN.fullmatch(token) is None for token in argv):
        return False
    if argv[0] in _ANY_ARGUMENT:
        return True
    if argv[0] != "git" or len(argv) < 2:
        return False
    return _git_only_looks(argv[1], argv[2:]) and _git_settings_are_closed(cwd, workspace_root)


def _git_only_looks(command: str, arguments: Sequence[str]) -> bool:
    options = _GIT_OPTIONS.get(command)
    if options is None:
        return False
    for argument in arguments:
        if argument == "--" or options.fullmatch(argument) is not None:
            continue
        # A name after `git branch` makes a branch; elsewhere it is a commit or a path.
        if argument.startswith("-") or command == "branch":
            return False
    return True


def _git_settings_are_closed(cwd: str, workspace_root: str) -> bool:
    """Whether git takes its settings, which can name programs, from the workspace's own ``.git``.

    The session cannot write there, but it can make a repository in a directory below, or inside
    a submodule, and git then runs what that one's settings name.
    """
    root = os.path.realpath(workspace_root)
    current = os.path.realpath(cwd)
    if not os.path.lexists(os.path.join(root, ".git")) or not is_inside(current, root):
        return False
    if any(os.path.lexists(os.path.join(root, name)) for name in (".gitmodules", ".git/modules")):
        return False
    while current != root:
        # A directory with a HEAD can be a repository without a `.git`.
        if any(os.path.lexists(os.path.join(current, name)) for name in (".git", "HEAD")):
            return False
        current = os.path.dirname(current)
    return True


# -- the same command --------------------------------------------------------------------------

MAX_NAMED_FILES = 32
MAX_NAMED_BYTES = 8 * 1024 * 1024
_WRITES_TO = frozenset({">", ">>", "&>", ">|"})
"""What comes after one of these is written, so what it held before does not matter."""
_SAYS_NOTHING = "description"
"""The agent's own words about a command; they do not change what it does."""


def command_fingerprint(tool_input: Mapping[str, JsonValue], *, cwd: str) -> str | None:
    """The digest of a command: its text, its options, the directory, and the files it names.

    So a script that changed is another command. A file counts when a word of the command is its
    path from ``cwd``. What the files load, what a directory holds and what a variable stands for
    is not covered. ``None`` when that cannot be computed: such a command is asked about each time.
    """
    command = tool_input.get("command")
    if not isinstance(command, str):
        return None
    directory = os.path.realpath(cwd)
    files = _named_files(command, directory)
    if files is None:
        return None
    given: dict[str, JsonValue] = {
        key: value for key, value in tool_input.items() if key != _SAYS_NOTHING
    }
    text = canonical_json({"input": given, "cwd": directory, "files": files})
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _named_files(command: str, cwd: str) -> dict[str, JsonValue] | None:
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    found: dict[str, JsonValue] = {}
    left = MAX_NAMED_BYTES
    try:
        words = list(lexer)
    except ValueError:
        return None
    before = ""
    for word in words:
        written, before = before in _WRITES_TO, word
        if written:
            continue
        for name in {word, word.partition("=")[2]} - {""}:
            try:
                data = _regular_file(os.path.join(cwd, name), left)
            except (OSError, ValueError):
                continue
            if data is None or len(found) >= MAX_NAMED_FILES:
                return None
            left -= len(data)
            found[name] = hashlib.sha256(data).hexdigest()
    return found


def _regular_file(path: str, limit: int) -> bytes | None:
    """The content; ``OSError`` when there is no such file, ``None`` when it is too large."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        data = handle.read(limit + 1)
    return None if len(data) > limit else data
