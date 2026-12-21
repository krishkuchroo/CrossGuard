"""Build the tar a worker posts to the launcher's ``/v1/build``: two source trees and a file list.

The archive holds exactly ``src/`` (the head tree), ``default/`` (the default branch's tree) and
``build.json``, the list of dependency files to install. It holds no Dockerfile and no runner:
the launcher owns both and refuses an archive that carries either.

Which requirements files are installed: every root-level ``requirements*.txt`` in the head tree.
A file the head leaves as the default branch has it is taken from the default tree; a file the
head adds or changes is taken from the head's. A file the head deletes is not installed. This
decides only which text pip reads, and the launcher builds the install line itself.

The trees come from an untrusted pull request, so nothing here follows a link: directories are
walked with ``os.walk(followlinks=False)``, regular files are opened with ``O_NOFOLLOW`` and
checked with ``fstat``, and a symbolic link is kept only when it is relative and stays inside its
own tree (the same rule the launcher applies); any other link is skipped and counted in
``skipped_links``. ``.git`` is never included. Limits on total bytes and member count raise
``ContextError`` naming the limit only, never a path or content. This module does not import the
container runtime and holds no Docker code.
"""

from __future__ import annotations

import io
import json
import os
import posixpath
import re
import stat
import tarfile
from dataclasses import dataclass
from typing import Final

REQUIREMENTS_NAME: Final = re.compile(r"^requirements[A-Za-z0-9_.-]*\.txt$")
MAX_BYTES: Final = 209_715_200
MAX_MEMBERS: Final = 50_000
MAX_DEPENDENCY_FILES: Final = 10
_MAX_DEPENDENCY_BYTES: Final = 1 << 20
_READ_CHUNK: Final = 1 << 20


class ContextError(Exception):
    """The trees cannot be packed. The message is a fixed reason code, never a name or content."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class ContextBuild:
    """``dependency_files`` are ``(tree, name)`` pairs with ``tree`` ``"head"`` or ``"default"``."""

    tar: bytes
    skipped_links: int
    dependency_files: tuple[tuple[str, str], ...]


def _read_regular(path: str, limit: int) -> bytes | None:
    """The bytes of a regular file read without following a link; ``None`` if it is not one or
    is larger than ``limit``."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return None
        return handle.read(limit + 1)


def _requirements_files(root: str) -> list[str]:
    names: list[str] = []
    try:
        listing = os.listdir(root)
    except OSError:
        return names
    for name in listing:
        if REQUIREMENTS_NAME.fullmatch(name) is None:
            continue
        try:
            if stat.S_ISREG(os.lstat(os.path.join(root, name)).st_mode):
                names.append(name)
        except OSError:
            continue
    return sorted(names)


def select_dependency_files(
    head_dir: str | os.PathLike[str], default_dir: str | os.PathLike[str]
) -> tuple[tuple[str, str], ...]:
    """The ``(tree, name)`` pairs to install, sorted by name; see the module docstring."""
    head_dir = os.fspath(head_dir)
    default_dir = os.fspath(default_dir)
    default_names = set(_requirements_files(default_dir))
    chosen: list[tuple[str, str]] = []
    for name in _requirements_files(head_dir):
        head_bytes = _read_regular(os.path.join(head_dir, name), _MAX_DEPENDENCY_BYTES)
        default_bytes = (
            _read_regular(os.path.join(default_dir, name), _MAX_DEPENDENCY_BYTES)
            if name in default_names
            else None
        )
        same = head_bytes is not None and head_bytes == default_bytes
        chosen.append(("default" if same else "head", name))
    if len(chosen) > MAX_DEPENDENCY_FILES:
        raise ContextError("too_many_dependency_files")
    return tuple(chosen)


def _link_stays_inside(parts: tuple[str, ...], target: str) -> bool:
    """The launcher's rule: relative, ``..`` only as a leading run, resolves inside the tree."""
    if not target or target.startswith("/") or "\\" in target or "\x00" in target:
        return False
    seen_plain = False
    for segment in target.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if seen_plain:
                return False
        else:
            seen_plain = True
    resolved = posixpath.normpath(posixpath.join("/".join(parts[:-1]), target))
    return resolved == parts[0] or resolved.startswith(parts[0] + "/")


class _Packer:
    def __init__(self, tar: tarfile.TarFile, max_bytes: int, max_members: int) -> None:
        self.tar = tar
        self.max_bytes = max_bytes
        self.max_members = max_members
        self.bytes = 0
        self.members = 0
        self.skipped_links = 0

    def _member(self, name: str, kind: bytes, mode: int) -> tarfile.TarInfo:
        self.members += 1
        if self.members > self.max_members:
            raise ContextError("too_many_members")
        info = tarfile.TarInfo(name)
        info.type = kind
        info.mode = mode
        info.mtime = 0
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        return info

    def directory(self, name: str) -> None:
        self.tar.addfile(self._member(name, tarfile.DIRTYPE, 0o755))

    def link(self, name: str, parts: tuple[str, ...], path: str) -> None:
        try:
            target = os.readlink(path)
        except OSError:
            self.skipped_links += 1
            return
        if not _link_stays_inside(parts, target):
            self.skipped_links += 1
            return
        info = self._member(name, tarfile.SYMTYPE, 0o777)
        info.linkname = target
        self.tar.addfile(info)

    def file(self, name: str, path: str) -> None:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            return
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                return
            self.bytes += info.st_size
            if self.bytes > self.max_bytes:
                raise ContextError("too_large")
            entry = self._member(name, tarfile.REGTYPE, 0o755 if info.st_mode & 0o111 else 0o644)
            entry.size = info.st_size
            data = handle.read(info.st_size + 1)
        if len(data) != info.st_size:
            raise ContextError("tree_changed")
        self.tar.addfile(entry, io.BytesIO(data))

    def tree(self, root: str, name: str) -> None:
        if not os.path.isdir(root):
            raise ContextError("not_a_directory")
        self.directory(name)
        for current, dirnames, filenames in os.walk(root, followlinks=False):
            relative = os.path.relpath(current, root)
            prefix = name if relative == "." else f"{name}/{relative.replace(os.sep, '/')}"
            entries = sorted([*dirnames, *filenames])
            real_dirs: list[str] = []
            for entry in entries:
                if entry == ".git":
                    continue
                path = os.path.join(current, entry)
                member = f"{prefix}/{entry}"
                if "\\" in entry or "\x00" in entry:
                    raise ContextError("bad_member_name")
                try:
                    mode = os.lstat(path).st_mode
                except OSError:
                    continue
                if stat.S_ISLNK(mode):
                    self.link(member, tuple(member.split("/")), path)
                elif stat.S_ISDIR(mode):
                    self.directory(member)
                    real_dirs.append(entry)
                elif stat.S_ISREG(mode):
                    self.file(member, path)
            dirnames[:] = real_dirs


def build_context(
    head_dir: str | os.PathLike[str],
    default_dir: str | os.PathLike[str],
    *,
    max_bytes: int = MAX_BYTES,
    max_members: int = MAX_MEMBERS,
) -> ContextBuild:
    """Pack the two trees and ``build.json`` into an uncompressed PAX tar held in memory."""
    head_root = os.fspath(head_dir)
    default_root = os.fspath(default_dir)
    dependency_files = select_dependency_files(head_root, default_root)
    spec = {"dependency_files": [{"tree": tree, "path": name} for tree, name in dependency_files]}
    spec_bytes = json.dumps(spec, sort_keys=True).encode("utf-8")
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tar:
        packer = _Packer(tar, max_bytes, max_members)
        packer.tree(head_root, "src")
        packer.tree(default_root, "default")
        info = tarfile.TarInfo("build.json")
        info.size = len(spec_bytes)
        info.mode = 0o644
        info.mtime = 0
        tar.addfile(info, io.BytesIO(spec_bytes))
    return ContextBuild(out.getvalue(), packer.skipped_links, dependency_files)
