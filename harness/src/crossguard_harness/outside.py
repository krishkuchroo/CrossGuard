"""Outside content, and what makes two commands the same.

Once a session has read something from outside, a person is asked before a shell command that is
not harmless (``harmless.py``). This module says whether a call brings outside content in, and
whether a command is the one that a person already approved.
"""

from __future__ import annotations

import hashlib
import os
import shlex
import stat
from collections.abc import Mapping

from pydantic import JsonValue

from crossguard_contracts import ArgLabel, PolicyInput, PolicySource, canonical_json

from .labels import MCP_PREFIX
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
