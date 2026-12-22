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
  the link on disk still leads to the same place (``_same_target``). A tidied ``a/../b``, an
  empty target and ``f/`` where ``f`` is a file do not: they are refused;
* a submodule must be an empty directory. Its content is in another repository: it is not
  downloaded, not compared and not scanned;
* a directory counts only through what is in it, as in git; an extra empty one is a difference.

Nothing is dropped quietly: a member that extraction refuses (an absolute link, one that leads out
of the tree, a backslash in a name, a very deep path) already refuses the archive before the
comparison.

A refusal is final, so only what is known to come from the commit is one: what the checks here
refuse, and the errors named in ``_is_the_commits``. Before either counts, the archive must have
the checksum it ends with and the disk must keep the executable bit, because a damaged download
and such a disk look like a difference too. Everything else can be tried again: a full disk, a
stop signal, a member that no commit can cause, and anything nobody thought of. In each case there
is no tree at the destination, so nothing is scanned.
"""

from __future__ import annotations

import errno
import gzip
import hashlib
import logging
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

_log = logging.getLogger(__name__)

MAX_MEMBERS: Final = 50_000
MAX_BYTES: Final = 500 * 1024 * 1024
MAX_DEPTH: Final = 100
"""Parts in a path, the archive's top folder included.

Removing a tree holds one open file per level. A process may often open only 256 (the macOS
default), and it has other files open, so removing a deeper tree can fail.
"""

MAX_LINK_CHARS: Final = 4096
"""Linux cannot hold a longer link target, and checking very long ones can take minutes."""

FILE: Final = "100644"
EXECUTABLE: Final = "100755"
SYMLINK: Final = "120000"
SUBMODULE: Final = "160000"


@dataclass(frozen=True)
class TreeEntry:
    """What a commit holds at one path: git's mode, and the blob id unless it is a submodule."""

    mode: str
    blob_id: str | None


_NAMES_THE_DISK_REFUSES: Final = frozenset(
    {
        errno.ENAMETOOLONG,
        errno.EILSEQ,  # a name that is not UTF-8, on macOS
        errno.ELOOP,  # links that lead to each other
        # a file and a directory of one name: below a link, or "Docs" beside "docs/" on a disk
        # that ignores case
        errno.EEXIST,
        errno.ENOTDIR,
        errno.EISDIR,
    }
)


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


def _is_the_commits(error: Exception) -> bool:
    """Whether ``error`` can only come from the names and links in the commit."""
    if isinstance(error, (tarfile.FilterError, RecursionError)):
        return True  # the second: a chain of about 1,000 links, on Python 3.12
    return isinstance(error, OSError) and error.errno in _NAMES_THE_DISK_REFUSES


def _is_whole(archive: Path, max_bytes: int) -> bool:
    """Whether the gzip file ``archive`` has the checksum it ends with.

    ``tarfile`` stops reading before the checksum. A file with more than ``max_bytes`` counts as
    whole: the author of a commit can make one that takes many minutes to read.
    """
    try:
        with gzip.open(archive) as file:
            while max_bytes > 0:
                chunk = file.read(1024 * 1024)
                if not chunk:
                    break
                max_bytes -= len(chunk)
    except Exception:  # a stop signal or a disk error is not the commit's fault either
        return False
    return True


def _keeps_the_executable_bit(directory: Path) -> bool:
    try:
        with tempfile.NamedTemporaryFile(dir=directory) as probe:
            for mode in (0o755, 0o644):
                os.chmod(probe.name, mode)
                if (os.stat(probe.name).st_mode ^ mode) & stat.S_IXUSR:
                    return False
    except Exception:
        return False
    return True


def _check_end(tar: tarfile.TarFile) -> None:
    """Raise ``ReadError`` unless ``tar``, read to its last member, has its end marker.

    A tar ends with two empty blocks. ``tarfile`` stops at the first, and takes a tar that was
    cut before it for a shorter one, which would then look like a commit that hides files.
    """
    block = bytes(tarfile.BLOCKSIZE)
    if tar.fileobj.read(len(block)) != block:
        raise tarfile.ReadError("no end marker")


def _check_name(name: str) -> None:
    parts = PurePosixPath(name).parts
    if len(parts) > MAX_DEPTH:
        raise _unsafe("too many directory levels")
    if name.startswith("/") or "\\" in name or ".." in parts or "\x00" in name:
        raise _unsafe("member path")


def _check_link(name: str, target: str) -> None:
    if len(target) > MAX_LINK_CHARS or target.count("/") > MAX_DEPTH or "\x00" in target:
        raise _unsafe("link target")
    # The data filter allows one level more: it is given the directory above the tree. It writes
    # the target tidied like this, so ".." is only ever at its start, and no chain of links that
    # pass here leads out of the tree.
    inside = os.path.normpath(os.path.join(os.path.dirname(name.partition("/")[2]), target))
    if inside.partition("/")[0] == "..":
        raise _unsafe("link out of the tree")


def _blob_id(chunks: Iterator[bytes], size: int) -> str:
    # git's own object id, and the only digest of a file that GitHub's listing gives
    digest = hashlib.sha1(b"blob %d\x00" % size, usedforsecurity=False)
    for chunk in chunks:
        digest.update(chunk)
    return digest.hexdigest()


def _same_target(path: str, link_text: str, target: str) -> bool:
    """Whether the link at ``path``, on disk with ``target``, leads where ``link_text`` leads."""
    # PurePosixPath drops "." and empty parts and keeps "..", but it reads "" as "."
    if not link_text or PurePosixPath(link_text) != PurePosixPath(target):
        return False
    # "f/" and "f/." work for a directory only, "f" for a file too
    wants_directory = link_text.rpartition("/")[2] in {"", "."}
    return not wants_directory or os.path.isdir(path) or not os.path.exists(path)


def _entry_on_disk(path: str, info: os.stat_result, link_text: str | None) -> TreeEntry:
    if stat.S_ISLNK(info.st_mode):
        target = os.readlink(path)
        if link_text is not None and _same_target(path, link_text, target):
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
    path. On any failure neither ``dest`` nor the staging directory next to it remains, unless
    removing them fails too, which is logged.

    Raises ``TreeRefusedError`` when the commit is known to be the cause (see the module's text),
    and a plain ``GitHubError`` for everything else that goes wrong while the tree is made.
    """
    if dest.exists() or dest.is_symlink():
        raise GitHubError("the destination already exists")
    dest.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{dest.name}-staging-", dir=dest.parent))
    try:
        # level 2: a chmod that fails is an error, not a file with another mode
        with tarfile.open(archive, mode="r:gz", errorlevel=2) as tar:
            members: list[tarfile.TarInfo] = []
            total = 0
            for member in tar:
                if len(members) >= max_members:
                    raise _unsafe("too many members")
                _check_name(member.name)
                if member.issym():
                    _check_link(member.name, member.linkname)
                elif not (member.isreg() or member.isdir()):
                    raise GitHubError("a member that git archive does not write")
                # None is documented for "do not set it": a commit can have a date the disk refuses
                member.mtime = None  # pyright: ignore[reportAttributeAccessIssue]
                tarfile.data_filter(member, str(staging))
                if member.isreg():
                    total += member.size
                    if total > max_bytes:
                        raise _unsafe("too many bytes")
                members.append(member)
            _check_end(tar)
            tar.extractall(staging, members=members, filter="data")
        entries = list(staging.iterdir())
        if len(entries) != 1 or entries[0].is_symlink() or not entries[0].is_dir():
            raise GitHubError("the archive has not one top-level directory")
        _check_tree(entries[0], members, expected)
        entries[0].rename(dest)
        staging.rmdir()
    except Exception as exc:
        refusal = None
        if isinstance(exc, TreeRefusedError):
            refusal = exc
        elif _is_the_commits(exc):
            refusal = _unsafe(type(exc).__name__)
        if refusal and not (
            _is_whole(archive, 2 * max_bytes) and _keeps_the_executable_bit(staging)
        ):
            refusal = None
        _cleanup(staging, dest)
        # raised without the cause: its text can name files
        if refusal:
            raise refusal from None
        if isinstance(exc, GitHubError) and not isinstance(exc, TreeRefusedError):
            raise
        raise GitHubError("the archive could not be extracted") from None
    return dest


def _cleanup(staging: Path, dest: Path) -> None:
    """Remove what was written. It never raises: the caller is about to say why it stopped, and
    another error in its place would turn a refusal into something that is tried again."""
    for path in (staging, dest):
        try:
            _remove_tree(path)
        except Exception as exc:
            _log.error("tree not removed error=%s", type(exc).__name__)
