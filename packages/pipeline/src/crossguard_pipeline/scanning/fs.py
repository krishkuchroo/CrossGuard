"""File-system access for attacker-chosen paths, and the private scan workspaces.

Every path in ``ReviewContext.changed_files`` is chosen by the pull request's
author. ``classify_path`` and ``read_regular`` walk such a path one component
at a time with ``O_NOFOLLOW`` and ``dir_fd``, so a symlink anywhere along the
path is refused rather than followed, and a file is read from the same
descriptor its type was checked on.
"""

from __future__ import annotations

import errno
import hashlib
import os
import shutil
import stat
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Literal

from .model import Target

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_CHUNK = 1 << 20


def validate_repo_path(path: str) -> bool:
    """A normalised repository-relative POSIX path: no leading ``/``, backslash,
    NUL, or empty, ``.`` or ``..`` segment."""
    if not path or path.startswith("/") or "\\" in path or "\x00" in path:
        return False
    return all(part not in ("", ".", "..") for part in path.split("/"))


class PathKind(StrEnum):
    REGULAR = "regular"
    SYMLINK = "symlink"
    DIRECTORY = "directory"
    OTHER = "other"
    MISSING = "missing"


class UnsafePathError(OSError):
    """A path was refused. ``kind`` says why; the message names no file content."""

    def __init__(self, kind: PathKind | Literal["too-large"]) -> None:
        super().__init__(f"refused path: {kind}")
        self.kind: PathKind | Literal["too-large"] = kind


def _open_parent(root: Path, parts: Sequence[str]) -> int:
    """Open the directory holding the last component; raises OSError."""
    fd = os.open(root, _DIR_FLAGS)
    try:
        for part in parts[:-1]:
            nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = nxt
    except BaseException:
        os.close(fd)
        raise
    return fd


def _kind_of_mode(mode: int) -> PathKind:
    if stat.S_ISLNK(mode):
        return PathKind.SYMLINK
    if stat.S_ISDIR(mode):
        return PathKind.DIRECTORY
    if stat.S_ISREG(mode):
        return PathKind.REGULAR
    return PathKind.OTHER


def _walk_error_kind(exc: OSError) -> PathKind:
    if isinstance(exc, FileNotFoundError):
        return PathKind.MISSING
    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
        return PathKind.SYMLINK
    return PathKind.OTHER


def classify_path(root: Path, rel: str) -> PathKind:
    """What ``rel`` is under ``root``, without following any symlink.

    An intermediate component that is a symlink or not a directory counts as
    SYMLINK: the path cannot be reached without following something.
    Raises ``UnsafePathError`` for a path that fails ``validate_repo_path``.
    """
    if not validate_repo_path(rel):
        raise UnsafePathError(PathKind.OTHER)
    parts = rel.split("/")
    try:
        fd = _open_parent(root, parts)
    except OSError as exc:
        return _walk_error_kind(exc)
    try:
        st = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return PathKind.MISSING
    except OSError as exc:
        return _walk_error_kind(exc)
    finally:
        os.close(fd)
    return _kind_of_mode(st.st_mode)


def _open_regular(root: Path, rel: str) -> tuple[int, os.stat_result]:
    """A descriptor on the regular file ``rel`` under ``root`` and its ``fstat``.

    Raises ``UnsafePathError`` when the path is invalid or is not a regular
    file reached without following a symlink. The caller closes the descriptor.
    """
    if not validate_repo_path(rel):
        raise UnsafePathError(PathKind.OTHER)
    parts = rel.split("/")
    try:
        parent = _open_parent(root, parts)
    except OSError as exc:
        raise UnsafePathError(_walk_error_kind(exc)) from None
    try:
        try:
            fd = os.open(parts[-1], _FILE_FLAGS, dir_fd=parent)
        except OSError as exc:
            kind = _walk_error_kind(exc)
            if kind is PathKind.OTHER:
                try:
                    st = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                    kind = _kind_of_mode(st.st_mode)
                except OSError:
                    pass
            raise UnsafePathError(kind) from None
    finally:
        os.close(parent)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise UnsafePathError(_kind_of_mode(st.st_mode))
    except BaseException:
        os.close(fd)
        raise
    return fd, st


def read_regular(root: Path, rel: str, *, max_bytes: int | None = None) -> bytes:
    """The bytes of the regular file ``rel`` under ``root``.

    Raises ``UnsafePathError`` when the path is invalid, is not a regular file
    reached without following a symlink, or is larger than ``max_bytes``.
    """
    fd, st = _open_regular(root, rel)
    try:
        if max_bytes is not None and st.st_size > max_bytes:
            raise UnsafePathError("too-large")
        chunks: list[bytes] = []
        total = 0
        limit = None if max_bytes is None else max_bytes + 1
        while limit is None or total < limit:
            want = _CHUNK if limit is None else min(_CHUNK, limit - total)
            chunk = os.read(fd, want)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if max_bytes is not None and total > max_bytes:
            raise UnsafePathError("too-large")
        return b"".join(chunks)
    finally:
        os.close(fd)


def digest_regular(root: Path, rel: str) -> tuple[str, bool]:
    """The SHA-256 hex digest of the regular file ``rel`` under ``root``, and
    whether any of its executable bits is set.

    Same refusals as ``read_regular``; a file of any size is accepted, read in
    chunks. The mode is the one of the descriptor the bytes are read from.
    """
    fd, st = _open_regular(root, rel)
    try:
        digest = hashlib.sha256()
        while chunk := os.read(fd, _CHUNK):
            digest.update(chunk)
        return digest.hexdigest(), bool(st.st_mode & 0o111)
    finally:
        os.close(fd)


def read_prefix(root: Path, rel: str, n: int = 256) -> bytes:
    """At most the first ``n`` bytes of the regular file ``rel`` under ``root``.

    Same refusals as ``read_regular``; a file of any size is accepted.
    """
    fd, _ = _open_regular(root, rel)
    try:
        chunks: list[bytes] = []
        total = 0
        while total < n:
            chunk = os.read(fd, n - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class RunDirs:
    """One tool run's private directories.

    ``ws`` is the tool's working directory and scan root; the copied files sit
    one level below it in ``tree``, so a configuration or ignore file among them
    is scanned as content and not honoured. ``trusted`` holds the configuration
    this package chose for the tool.
    """

    root: Path
    ws: Path
    tree: Path
    out: Path
    home: Path
    tmp: Path
    trusted: Path


def make_run_dirs(prefix: str) -> RunDirs:
    root = Path(os.path.realpath(tempfile.mkdtemp(prefix=prefix)))
    dirs = RunDirs(
        root=root,
        ws=root / "ws",
        tree=root / "ws" / "tree",
        out=root / "out",
        home=root / "home",
        tmp=root / "tmp",
        trusted=root / "trusted",
    )
    for path in (dirs.tree, dirs.out, dirs.home, dirs.tmp, dirs.trusted):
        path.mkdir(parents=True, exist_ok=True)
    return dirs


def remove_run_dirs(dirs: RunDirs) -> None:
    shutil.rmtree(dirs.root, ignore_errors=True)


_REFUSAL_REASONS: dict[PathKind | str, str] = {
    PathKind.SYMLINK: "symlink",
    PathKind.DIRECTORY: "directory",
    PathKind.OTHER: "not-regular-file",
    PathKind.MISSING: "missing",
    "too-large": "too-large",
}


def copy_targets(
    source_root: Path,
    targets: Sequence[Target],
    tree: Path,
    *,
    max_bytes: int | None,
) -> tuple[tuple[Target, ...], dict[str, str]]:
    """Copy each target's bytes from ``source_root`` to ``tree/<target.path>``.

    Returns the targets copied and, for each refused one, a code-written reason
    (``symlink``, ``directory``, ``not-regular-file``, ``missing``, ``too-large``).
    """
    copied: list[Target] = []
    refused: dict[str, str] = {}
    for target in targets:
        if not validate_repo_path(target.path):
            refused[target.path] = "not-regular-file"
            continue
        try:
            data = read_regular(source_root, target.source, max_bytes=max_bytes)
        except UnsafePathError as exc:
            refused[target.path] = _REFUSAL_REASONS.get(exc.kind, "not-regular-file")
            continue
        dest = tree.joinpath(*target.path.split("/"))
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        except OSError:
            refused[target.path] = "not-regular-file"
            continue
        copied.append(target)
    return tuple(copied), refused


def store_artifact(artifact_dir: Path, data: bytes, suffix: str) -> str:
    """Store ``data`` under its SHA-256 and return ``sha256:<hex>``."""
    digest = hashlib.sha256(data).hexdigest()
    artifact_dir.mkdir(parents=True, exist_ok=True)
    dest = artifact_dir / f"{digest}{suffix}"
    if not dest.exists():
        fd, tmp_name = tempfile.mkstemp(dir=artifact_dir, prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            os.replace(tmp_name, dest)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
    return f"sha256:{digest}"
