"""Bounded extraction of a repository tarball.

A pull request's tree is untrusted: file names, link targets and sizes are all chosen by its
author. Every member is checked before anything is written, extraction uses the standard
library's ``data`` filter, and the tree appears at its destination only when all of it was
extracted inside the limits. No ``git`` binary and no child process is involved.

The archive is not taken as the commit's content either. ``git archive`` obeys the
``.gitattributes`` inside the commit it archives, so the author of that commit can leave files
out (``export-ignore``) or have their bytes rewritten (``export-subst``, ``ident``, ``eol``).
What was extracted is therefore compared with the commit's own tree listing, which no file in
the commit can change, and any difference refuses the whole archive:

* a file must be there with the listed blob id and the listed executable bit;
* a symbolic link must be a link whose target text has the listed blob id. The ``data`` filter
  tidies a target (``./a`` becomes ``a``), so the text is taken from the archive, and only if
  the link on disk still names the same path. ``a/../b`` does not: it is refused;
* a submodule must be an empty directory. Its content is in another repository: it is not
  downloaded, not compared and not scanned;
* a directory counts only through what is in it, as in git; an extra empty one is a difference.

Nothing is dropped quietly: a member that extraction refuses (an absolute or escaping link, a
device, a backslash in a name, a name too long for the disk, a loop of links) already refuses the
archive before the comparison.
"""

from __future__ import annotations

import errno
import hashlib
import os
import shutil
import stat
import tarfile
import tempfile
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

from .github_port import GitHubError, TreeRefusedError

MAX_MEMBERS: Final = 50_000
MAX_BYTES: Final = 500 * 1024 * 1024

FILE: Final = "100644"
EXECUTABLE: Final = "100755"
SYMLINK: Final = "120000"
SUBMODULE: Final = "160000"


@dataclass(frozen=True)
class TreeEntry:
    """What a commit holds at one path: git's mode, and the blob id unless it is a submodule."""

    mode: str
    blob_id: str | None


_NAME_ERRNOS: Final = frozenset({errno.ENAMETOOLONG, errno.ELOOP, errno.EILSEQ})
"""What a commit's own names and links can make the disk answer, on every try."""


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


def _blob_id(chunks: Iterator[bytes], size: int) -> str:
    # git's own object id, and the only digest of a file that GitHub's listing gives
    digest = hashlib.sha1(b"blob %d\x00" % size, usedforsecurity=False)
    for chunk in chunks:
        digest.update(chunk)
    return digest.hexdigest()


def _entry_on_disk(path: str, info: os.stat_result, link_text: str | None) -> TreeEntry:
    if stat.S_ISLNK(info.st_mode):
        target = os.readlink(path)
        # PurePosixPath drops "." and empty parts and keeps "..", so equal means the same path
        if link_text is not None and PurePosixPath(link_text) == PurePosixPath(target):
            target = link_text
        text = os.fsencode(target)
        return TreeEntry(SYMLINK, _blob_id(iter((text,)), len(text)))
    with open(path, "rb") as file:
        blob_id = _blob_id(iter(lambda: file.read(1024 * 1024), b""), info.st_size)
    return TreeEntry(EXECUTABLE if info.st_mode & stat.S_IXUSR else FILE, blob_id)


def _tree_on_disk(root: Path, link_texts: Mapping[str, str]) -> dict[str, TreeEntry]:
    """Every file, link and empty directory under ``root``; an empty one can be a submodule."""
    found: dict[str, TreeEntry] = {}
    pending = [""]
    while pending:
        parent = pending.pop()
        with os.scandir(root / parent) as entries:
            names = [entry.name for entry in entries]
        if not names and parent:
            found[parent] = TreeEntry(SUBMODULE, None)
        for name in names:
            relative = f"{parent}/{name}" if parent else name
            path = os.path.join(root, relative)
            info = os.lstat(path)
            if stat.S_ISDIR(info.st_mode):
                pending.append(relative)
            else:
                found[relative] = _entry_on_disk(path, info, link_texts.get(relative))
    return found


def _check_tree(
    root: Path, members: list[tarfile.TarInfo], expected: Mapping[str, TreeEntry]
) -> None:
    link_texts = {m.name.partition("/")[2]: m.linkname for m in members if m.issym()}
    found = _tree_on_disk(root, link_texts)
    missing = len(expected.keys() - found.keys())
    unexpected = len(found.keys() - expected.keys())
    different = sum(found[path] != expected[path] for path in expected.keys() & found.keys())
    if missing or unexpected or different:
        # counts only: the paths are the author's text
        raise TreeRefusedError(
            "the archive does not match its commit"
            f" ({missing} missing, {unexpected} unexpected, {different} different)"
        )


def extract_tarball(
    archive: Path,
    dest: Path,
    expected: Mapping[str, TreeEntry],
    *,
    max_members: int = MAX_MEMBERS,
    max_bytes: int = MAX_BYTES,
) -> Path:
    """Extract the gzip tarball ``archive`` so that ``dest`` holds the tree directly.

    ``dest`` must not exist. The archive's single top-level directory becomes ``dest``, once it
    was found to hold exactly ``expected``: the commit's files, symbolic links and submodules by
    path. On any failure neither ``dest`` nor the staging directory next to it remains. What
    depends on the commit alone raises ``TreeRefusedError``; a damaged download or a full disk
    raises a plain ``GitHubError``.
    """
    if dest.exists() or dest.is_symlink():
        raise GitHubError("the destination already exists")
    dest.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{dest.name}-staging-", dir=dest.parent))
    try:
        with tarfile.open(archive, mode="r:gz") as tar:
            members: list[tarfile.TarInfo] = []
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
                members.append(member)
            tar.extractall(staging, members=members, filter="data")
        entries = list(staging.iterdir())
        if len(entries) != 1 or entries[0].is_symlink() or not entries[0].is_dir():
            raise _unsafe("not one top-level directory")
        _check_tree(entries[0], members, expected)
        entries[0].rename(dest)
        staging.rmdir()
    except GitHubError:
        _cleanup(staging, dest)
        raise
    except tarfile.FilterError as exc:
        _cleanup(staging, dest)
        raise _unsafe(type(exc).__name__) from None
    except Exception as exc:
        # corrupt gzip, truncated archive, disk errors: the cause text can name files
        _cleanup(staging, dest)
        if isinstance(exc, OSError) and exc.errno in _NAME_ERRNOS:
            raise _unsafe("a name or link the disk cannot hold") from None
        raise GitHubError("the archive could not be extracted") from None
    return dest


def _cleanup(staging: Path, dest: Path) -> None:
    _remove_tree(staging)
    _remove_tree(dest)
