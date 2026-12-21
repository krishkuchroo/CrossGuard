"""Bounded extraction of a repository tarball.

A pull request's tree is untrusted: file names, link targets and sizes are all chosen by its
author. Every member is checked before anything is written, extraction uses the standard
library's ``data`` filter, and the tree appears at its destination only when all of it was
extracted inside the limits. No ``git`` binary and no child process is involved.

GitHub builds the archive with ``git archive``, which obeys the ``.gitattributes`` of the commit
being archived, a file the pull request's author writes: ``export-ignore`` leaves files out and
other attributes rewrite them. So the caller passes the commit's file listing and what is on disk
is compared with it, by path, kind, executable bit and content id. The listing comes from the
commit's own tree objects, which no attribute changes.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import tarfile
import tempfile
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

from .github_port import GitHubError, TreeRefusedError

MAX_MEMBERS: Final = 50_000
MAX_BYTES: Final = 500 * 1024 * 1024

_LINK_MODE: Final = "120000"
_EXECUTABLE_MODE: Final = "100755"
_FILE_MODES: Final = frozenset({"100644", "100664"})  # git reads the old 100664 as 100644


@dataclass(frozen=True)
class TreeEntry:
    """One file or symbolic link of a commit: git's mode and the id of its content."""

    mode: str
    object_id: str


def _unsafe(reason: str) -> TreeRefusedError:
    return TreeRefusedError(f"unsafe or oversized archive ({reason})")


def _remove_tree(path: Path) -> None:
    def make_writable(function: Callable[[str], object], name: str, _error: BaseException) -> None:
        parent = os.path.dirname(name)
        os.chmod(parent, stat.S_IRWXU)
        function(name)

    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
    elif path.exists():
        shutil.rmtree(path, onexc=make_writable)


def _check_name(name: str) -> None:
    parts = PurePosixPath(name).parts
    if name.startswith("/") or "\\" in name or ".." in parts or "\x00" in name:
        raise _unsafe("member path")


def _blob_id(size: int, chunks: Iterable[bytes], like: str) -> str:
    """Git's id for a blob, in the hash that ``like`` was made with."""
    digest = hashlib.new("sha1" if len(like) == 40 else "sha256", usedforsecurity=False)
    digest.update(b"blob %d\0" % size)
    for chunk in chunks:
        digest.update(chunk)
    return digest.hexdigest()


def _is_entry(path: str, entry: TreeEntry, target: str | None) -> bool:
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode):
        # extraction may normalise a link's target, so its id is taken from the archive's text
        if target is None or os.readlink(path) not in {target, os.path.normpath(target)}:
            return False
        text = os.fsencode(target)
        found = _blob_id(len(text), (text,), entry.object_id)
        return entry.mode == _LINK_MODE and found == entry.object_id
    if not stat.S_ISREG(info.st_mode):
        return False
    executable = bool(info.st_mode & stat.S_IXUSR)
    if not (entry.mode == _EXECUTABLE_MODE if executable else entry.mode in _FILE_MODES):
        return False
    with open(path, "rb") as content:
        chunks = iter(lambda: content.read(1024 * 1024), b"")
        found = _blob_id(info.st_size, chunks, entry.object_id)
    return found == entry.object_id


def _check_tree(root: Path, expected: Mapping[str, TreeEntry], targets: Mapping[str, str]) -> None:
    """Every file and link under ``root`` is in ``expected``, and nothing in it is missing."""
    found = 0
    pending = [""]
    while pending:
        prefix = pending.pop()
        with os.scandir(root / prefix) as items:
            for item in items:
                name = prefix + item.name
                if item.is_dir(follow_symlinks=False):
                    pending.append(name + "/")
                    continue
                entry = expected.get(name)
                if entry is None or not _is_entry(item.path, entry, targets.get(name)):
                    raise TreeRefusedError("the archive is not the commit's tree")
                found += 1
    # each path on disk is there once, so equal numbers mean equal sets
    if found != len(expected):
        raise TreeRefusedError("the archive is not the commit's tree")


def extract_tarball(
    archive: Path,
    dest: Path,
    *,
    expected: Mapping[str, TreeEntry] | None = None,
    max_members: int = MAX_MEMBERS,
    max_bytes: int = MAX_BYTES,
) -> Path:
    """Extract the gzip tarball ``archive`` so that ``dest`` holds the tree directly.

    ``dest`` must not exist. The archive's single top-level directory becomes ``dest``. With
    ``expected``, every file and link of the commit by path, a tree that differs from it raises
    ``TreeRefusedError``. Submodules are not in it: an archive holds an empty directory for one,
    so a file found there is a difference. On any failure neither ``dest`` nor the staging
    directory next to it remains.
    """
    if dest.exists() or dest.is_symlink():
        raise GitHubError("the destination already exists")
    dest.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{dest.name}-staging-", dir=dest.parent))
    try:
        with tarfile.open(archive, mode="r:gz") as tar:
            members: list[tarfile.TarInfo] = []
            targets: dict[str, str] = {}
            total = 0
            for member in tar:
                if len(members) >= max_members:
                    raise _unsafe("too many members")
                _check_name(member.name)
                tarfile.data_filter(member, str(staging))
                if member.isreg():
                    total += member.size
                    if total > max_bytes:
                        raise _unsafe("too many bytes")
                elif member.issym():
                    targets["/".join(PurePosixPath(member.name).parts[1:])] = member.linkname
                members.append(member)
            tar.extractall(staging, members=members, filter="data")
        entries = list(staging.iterdir())
        if len(entries) != 1 or entries[0].is_symlink() or not entries[0].is_dir():
            raise _unsafe("not one top-level directory")
        if expected is not None:
            _check_tree(entries[0], expected, targets)
        entries[0].rename(dest)
        staging.rmdir()
    except GitHubError:
        _cleanup(staging, dest)
        raise
    except tarfile.FilterError as exc:
        _cleanup(staging, dest)
        raise _unsafe(type(exc).__name__) from None
    except Exception:
        # corrupt gzip, truncated archive, disk errors: the cause text can name files
        _cleanup(staging, dest)
        raise GitHubError("the archive could not be extracted") from None
    return dest


def _cleanup(staging: Path, dest: Path) -> None:
    _remove_tree(staging)
    _remove_tree(dest)
