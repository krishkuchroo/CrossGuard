"""Git's object ids, computed here and not taken from ``crossguard_api.tarball``.

The service compares every tree it downloads with the ids GitHub lists. If the fake used the
service's own function, a mistake in it would agree with itself.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Literal

FILE: Final = "100644"
EXECUTABLE: Final = "100755"
SYMLINK: Final = "120000"
DIRECTORY: Final = "040000"
"""As GitHub lists it; inside a tree object git writes it without the leading zero."""


@dataclass(frozen=True)
class GitFile:
    """The content of one file, or the target text of a symbolic link."""

    data: bytes
    mode: str = FILE


@dataclass(frozen=True)
class ListedEntry:
    path: str
    mode: str
    type: Literal["blob", "tree"]
    sha: str


def object_id(kind: str, body: bytes) -> str:
    text = f"{kind} {len(body)}".encode() + b"\x00" + body
    return hashlib.sha1(text, usedforsecurity=False).hexdigest()


def blob_id(data: bytes) -> str:
    return object_id("blob", data)


def tree_of(files: Mapping[str, GitFile]) -> tuple[str, tuple[ListedEntry, ...]]:
    """The id of the tree with ``files`` by path, and every entry below it, folders included."""
    listed: list[ListedEntry] = []
    direct: dict[str, tuple[str, str]] = {}  # name -> (mode, id)
    folders: dict[str, dict[str, GitFile]] = {}
    for path, file in files.items():
        first, slash, rest = path.partition("/")
        if slash:
            folders.setdefault(first, {})[rest] = file
        else:
            direct[first] = (file.mode, blob_id(file.data))
            listed.append(ListedEntry(first, file.mode, "blob", direct[first][1]))
    for name, content in folders.items():
        sha, below = tree_of(content)
        direct[name] = (DIRECTORY, sha)
        listed.append(ListedEntry(name, DIRECTORY, "tree", sha))
        listed += [ListedEntry(f"{name}/{e.path}", e.mode, e.type, e.sha) for e in below]

    def order(name: str) -> bytes:
        # git sorts a folder as if its name ended in a slash
        return f"{name}/".encode() if direct[name][0] == DIRECTORY else name.encode()

    body = b"".join(
        f"{direct[name][0].lstrip('0')} {name}".encode() + b"\x00" + bytes.fromhex(direct[name][1])
        for name in sorted(direct, key=order)
    )
    return object_id("tree", body), tuple(sorted(listed, key=lambda entry: entry.path))


def commit_id(tree: str, parents: tuple[str, ...], message: str) -> str:
    who = "loadtest <loadtest@example.invalid> 1700000000 +0000"
    lines = [f"tree {tree}", *(f"parent {p}" for p in parents), f"author {who}"]
    return object_id("commit", "\n".join([*lines, f"committer {who}", "", message, ""]).encode())
