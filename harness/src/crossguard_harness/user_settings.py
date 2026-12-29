"""What the person's own Claude Code settings open although the harness closes it.

``settings.json`` in the person's Claude Code directory still merges into a session. An entry there
is the person's decision and stays in force. The harness only says so by name, because the probe
of the closed places cannot see an entry for a place it does not look at.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from typing import Literal, cast

from .paths import is_within


def user_settings_path(environ: Mapping[str, str], user_home: str) -> str:
    directory = environ.get("CLAUDE_CONFIG_DIR") or os.path.join(user_home, ".claude")
    return os.path.join(directory, "settings.json")


def _entries(data: object, *keys: str) -> list[str]:
    for key in keys:
        if not isinstance(data, dict):
            return []
        data = cast("dict[str, object]", data).get(key)
    if not isinstance(data, list):
        return []
    return [entry for entry in cast("list[object]", data) if isinstance(entry, str) and entry]


def _place(entry: str, *, directory: str, user_home: str) -> str:
    """The real path of an entry. A pattern is taken as a name, which begins in the same place."""
    if entry == "~" or entry.startswith("~/"):
        path = user_home + entry[1:]
    elif entry.startswith("/"):
        path = "/" + entry.lstrip("/")
    else:
        path = os.path.join(directory, entry)
    return os.path.realpath(path)


def opened_by_user(
    *,
    platform: Literal["darwin", "linux"],
    environ: Mapping[str, str],
    user_home: str,
    opened: Sequence[str],
) -> tuple[str, ...]:
    """The entries, as written, that open more than ``opened``; none when the file has no such list.

    On Linux the sandbox leaves readable what a command may write, so those entries count as well.
    """
    path = user_settings_path(environ, user_home)
    try:
        with open(path, encoding="utf-8") as handle:
            data: object = json.load(handle)
    except (OSError, ValueError):
        return ()
    found = _entries(data, "sandbox", "filesystem", "allowRead")
    if platform == "linux":
        found += _entries(data, "sandbox", "filesystem", "allowWrite")
        found += _entries(data, "permissions", "additionalDirectories")
    directory = os.path.dirname(path)
    return tuple(
        entry
        for entry in dict.fromkeys(found)
        if not any(
            is_within(_place(entry, directory=directory, user_home=user_home), root)
            for root in opened
        )
    )
