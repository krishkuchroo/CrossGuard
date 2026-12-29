"""What the person's own Claude Code settings open although the harness closes it.

``settings.json`` in the person's Claude Code directory still merges into a session. An entry there
is the person's decision and stays in force. The harness only says so by name, because the probe
of the closed places cannot see an entry for a place it does not look at. Where the file is not
understood, that is said too: the agent may read more in it than the harness does.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from typing import Literal, NamedTuple, cast

from .paths import is_within

_EDIT_RULE = re.compile(r"Edit\((.+)\)", re.DOTALL)


class UserSettings(NamedTuple):
    opens: tuple[str, ...]
    """The entries, as written, that open more to reads than the profile does."""
    writes: tuple[str, ...]
    """The real paths of what a command may write because of this file."""
    problem: str | None
    """Why it is not known what the file opens."""


class _NotUnderstoodError(Exception):
    pass


def user_settings_path(environ: Mapping[str, str], user_home: str) -> str:
    directory = environ.get("CLAUDE_CONFIG_DIR") or os.path.join(user_home, ".claude")
    return os.path.join(directory, "settings.json")


def _load(path: str) -> object:
    try:
        # The agent reads a file that begins with a byte order mark, so it is read here as well.
        with open(path, encoding="utf-8-sig") as handle:
            text = handle.read()
    except (FileNotFoundError, NotADirectoryError):
        return {}
    except OSError:
        raise _NotUnderstoodError("it cannot be read") from None
    except ValueError:
        raise _NotUnderstoodError("it is not UTF-8") from None
    try:
        return json.loads(text) if text.strip() else {}
    except (ValueError, RecursionError):
        raise _NotUnderstoodError("it is not JSON") from None


def _entries(data: object, *keys: str) -> list[str]:
    """The list of texts below ``keys``, empty when there is none; anything else is refused."""
    for depth, key in enumerate(keys):
        if not isinstance(data, dict):
            name = ".".join(keys[:depth]) or "the file"
            raise _NotUnderstoodError(f"{name} is not an object")
        data = cast("dict[str, object]", data).get(key)
        if data is None:
            return []
    items = cast("list[object]", data) if isinstance(data, list) else [None]
    if not all(isinstance(item, str) for item in items):
        raise _NotUnderstoodError(f"{'.'.join(keys)} is not a list of texts")
    return [item for item in cast("list[str]", items) if item]


def _place(entry: str, *, home: str, slash: str, relative: str) -> str | None:
    """The real path of an entry, or None when it is no path. A pattern is taken as a name, which
    begins in the same place. ``slash`` and ``relative`` are where ``/x`` and ``x`` begin."""
    if entry == "~" or entry.startswith("~/"):
        path = home + entry[1:]
    elif entry.startswith("//"):
        path = "/" + entry.lstrip("/")
    elif entry.startswith("/"):
        path = slash + entry
    else:
        path = os.path.join(relative, entry)
    try:
        return os.path.realpath(path)
    except ValueError:
        return None


def read_user_settings(
    *,
    platform: Literal["darwin", "linux"],
    environ: Mapping[str, str],
    user_home: str,
    workspace: str,
    opened: Sequence[str],
) -> UserSettings:
    """What the file opens beyond ``opened``.

    On Linux the sandbox leaves readable what a command may write, so those entries count as well.
    The agent adds an ``Edit(...)`` rule to them. In such a rule ``/x`` begins at the settings and
    ``x`` in the workspace; elsewhere ``/x`` is absolute and ``x`` begins at the settings.
    """
    path = user_settings_path(environ, user_home)
    directory = os.path.dirname(path)
    try:
        data = _load(path)
        reads = _entries(data, "sandbox", "filesystem", "allowRead")
        writes = _entries(data, "sandbox", "filesystem", "allowWrite")
        writes += _entries(data, "permissions", "additionalDirectories")
        rules = _entries(data, "permissions", "allow")
    except _NotUnderstoodError as reason:
        return UserSettings((), (), str(reason))

    def of_path(entry: str) -> tuple[str, str | None]:
        return entry, _place(entry, home=user_home, slash="", relative=directory)

    written = [of_path(entry) for entry in writes]
    for rule in rules:
        found = _EDIT_RULE.fullmatch(rule)
        if found is not None:
            place = _place(found[1], home=user_home, slash=directory, relative=workspace)
            written.append((rule, place))
    counted = [of_path(entry) for entry in reads] + (written if platform == "linux" else [])
    opens = [
        entry
        for entry, place in counted
        if place is None or not any(is_within(place, root) for root in opened)
    ]
    # Without the star at the end, which stands for all that is in the directory.
    places = [place.removesuffix("/**") for _, place in written if place is not None]
    return UserSettings(tuple(dict.fromkeys(opens)), tuple(dict.fromkeys(places)), None)
