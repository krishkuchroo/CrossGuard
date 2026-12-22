"""Bounded extraction of a repository tarball.

A pull request's tree is untrusted: file names, link targets and sizes are all chosen by its
author. The archive is read once from start to end before anything is written, extraction uses the
standard library's ``data`` filter, and the tree appears at its destination only when all of it was
extracted inside the limits. No ``git`` binary and no child process is involved.

The archive is not taken as the commit's content either. ``git archive`` obeys the
``.gitattributes`` inside the commit it archives, so the author of that commit can leave files
out (``export-ignore``) or have their bytes rewritten (``export-subst``, ``ident``, ``eol``). It is
therefore compared with the commit's own tree listing, which no file in the commit can change:

* a file must be there with the listed blob id and the listed executable bit;
* a symbolic link must be a link whose target text has the listed blob id. The ``data`` filter
  tidies a target when it writes it (``./a`` becomes ``a``). A text for which that would lead to
  another place is refused: ``a/../b``, an empty one, and ``f/`` where ``f`` is a file;
* a submodule must be an empty directory. Its content is in another repository: it is not
  downloaded, not compared and not scanned;
* a directory counts only through what is in it, as in git; an extra empty one is a difference.

The comparison is made twice, and the two answer different questions:

1. With the archive alone, before anything is written. A refusal is final, so only what is known to
   come from the commit is one: a difference here, or a name or link that the checks here refuse,
   and only if the archive has the checksum it ends with.
2. With the tree on disk, after it was written. Nothing is scanned that does not match here too,
   but a difference is the disk's doing, not the commit's.

Everything but a refusal can be tried again: a damaged download, any error or silent fault of the
disk, a stop signal, a member that no commit can cause, and anything nobody thought of. In each
case there is no tree at the destination.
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
import zlib
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import IO, Final

from .github_port import GitHubError, TreeRefusedError

_log = logging.getLogger(__name__)

MAX_MEMBERS: Final = 50_000
MAX_BYTES: Final = 500 * 1024 * 1024
MAX_DEPTH: Final = 100
"""Parts in a path, the archive's top folder included.

Removing a tree holds one open file per level. A process may often open only 256 (the macOS
default), and it has other files open, so removing a deeper tree can fail.
"""

MAX_NAME_CHARS: Final = 255
MAX_PATH_CHARS: Final = 4096
"""No disk holds a longer name, and Linux no longer path or link target."""

FILE: Final = "100644"
EXECUTABLE: Final = "100755"
SYMLINK: Final = "120000"
SUBMODULE: Final = "160000"


@dataclass(frozen=True)
class TreeEntry:
    """What a commit holds at one path: git's mode, and the blob id unless it is a submodule."""

    mode: str
    blob_id: str | None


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


def _is_whole(archive: Path, max_bytes: int) -> bool:
    """Whether the gzip file ``archive`` has the checksum it ends with.

    ``tarfile`` stops reading before the checksum. A file with more than ``max_bytes`` counts as
    whole: the author of a commit can make one that takes many minutes to read.
    """
    try:
        with gzip.open(archive) as file:
            while max_bytes > 0 and (chunk := file.read(1024 * 1024)):
                max_bytes -= len(chunk)
    except (OSError, EOFError, zlib.error):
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
    if len(name) > MAX_PATH_CHARS or max(map(len, parts), default=0) > MAX_NAME_CHARS:
        raise _unsafe("member path too long")
    if name.startswith("/") or "\\" in name or ".." in parts or "\x00" in name:
        raise _unsafe("member path")
    if not _is_utf8(name):
        raise _unsafe("member path that is not UTF-8")


def _is_utf8(text: str) -> bool:
    try:
        text.encode()
    except UnicodeEncodeError:  # tarfile keeps such a byte as half of a surrogate pair
        return False
    return True


def _check_link(path: str, target: str) -> None:
    """Refuse the link at ``path`` in the tree if it is unsafe whatever else the tree holds.

    In a target that passes, ".." is only at the start and stays inside the tree. The directories
    above a link are real ones, so no chain of such links leads out of the tree.
    """
    if len(target) > MAX_PATH_CHARS or target.count("/") > MAX_DEPTH or "\x00" in target:
        raise _unsafe("link target")
    if target.startswith("/"):
        raise _unsafe("absolute link")
    # the data filter allows one level more: it is given the directory above the tree
    inside = os.path.normpath(os.path.join(os.path.dirname(path), target))
    if inside.partition("/")[0] == "..":
        raise _unsafe("link out of the tree")
    # PurePosixPath drops "." and empty parts and keeps "..", but it reads "" as "."
    if not target or PurePosixPath(target) != PurePosixPath(os.path.normpath(target)):
        raise _unsafe("link that extraction would change")


class _LeadsNowhereError(Exception):
    pass


class _Links:
    """Where the links of an archive lead, worked out from its own names alone."""

    def __init__(self, targets: Mapping[str, str], files: Mapping[str, TreeEntry]) -> None:
        self._targets = targets
        self._files = files
        self._ends: dict[str, tuple[str, int] | None] = {}

    def end(self, link: str, depth: int = 1) -> tuple[str, int]:
        """The path that ``link`` leads to in the end, and the number of links on the way.

        Raises ``_LeadsNowhereError`` for a circle, for a file that is used as a directory, and
        for more than ``MAX_DEPTH`` links: Linux follows 40.
        """
        if link not in self._ends:
            self._ends[link] = None  # for a circle, which comes back here before it is known
            here, count = os.path.dirname(link), 1
            for part in PurePosixPath(self._targets[link]).parts:
                if here in self._files and here not in self._targets:
                    raise _LeadsNowhereError
                here = os.path.dirname(here) if part == ".." else os.path.join(here, part)
                if here in self._targets:
                    if depth == MAX_DEPTH:
                        raise _LeadsNowhereError
                    here, more = self.end(here, depth + 1)
                    count += more
            if count <= MAX_DEPTH:
                self._ends[link] = here, count
        known = self._ends[link]
        if known is None:
            raise _LeadsNowhereError
        return known

    def lead_to_a_file_as_a_directory(self) -> bool:
        """Whether a link is written ``f/`` or ``f/.`` and ``f`` is a file.

        That works for a directory only, and extraction writes it as ``f``.
        """
        for link, target in self._targets.items():
            if target.rpartition("/")[2] in {"", "."}:
                try:
                    if self.end(link)[0] in self._files:
                        return True
                except _LeadsNowhereError:
                    continue
        return False

    def lead_nowhere(self) -> bool:
        for link in self._targets:
            try:
                self.end(link)
            except _LeadsNowhereError:
                return True
        return False


def _blob_id(chunks: Iterable[bytes], size: int) -> str:
    # git's own object id, and the only digest of a file that GitHub's listing gives
    digest = hashlib.sha1(b"blob %d\x00" % size, usedforsecurity=False)
    for chunk in chunks:
        digest.update(chunk)
    return digest.hexdigest()


def _chunks(file: IO[bytes]) -> Iterator[bytes]:
    return iter(lambda: file.read(1024 * 1024), b"")


@dataclass
class _Contents:
    """What an archive holds, read from the archive alone. Paths start below its top folder."""

    top: str = ""
    size: int = 0
    members: list[tarfile.TarInfo] = field(default_factory=list[tarfile.TarInfo])
    entries: dict[str, TreeEntry] = field(default_factory=dict[str, TreeEntry])
    links: dict[str, str] = field(default_factory=dict[str, str])
    folders: set[str] = field(default_factory=set[str])

    def read(self, tar: tarfile.TarFile, max_members: int, max_bytes: int) -> None:
        """Read ``tar`` from start to end; the limits are checked before a member is read."""
        for member in tar:
            if len(self.members) >= max_members:
                raise _unsafe("too many members")
            _check_name(member.name)
            top, _, path = member.name.partition("/")
            if not (path or member.isdir()) or (self.top or top) != top:
                raise GitHubError("the archive has not one top-level directory")
            self.top = top
            if member.isdir():
                self.folders.add(path)
            elif member.issym():
                _check_link(path, member.linkname)
                text = os.fsencode(member.linkname)
                self.links[path] = member.linkname
                self.entries[path] = TreeEntry(SYMLINK, _blob_id((text,), len(text)))
            elif member.isreg():
                self.size += member.size
                if self.size > max_bytes:
                    raise _unsafe("too many bytes")
                file = tar.extractfile(member)
                assert file is not None  # only for a member that is no file
                mode = EXECUTABLE if member.mode & stat.S_IXUSR else FILE
                self.entries[path] = TreeEntry(mode, _blob_id(_chunks(file), member.size))
            else:
                raise GitHubError("a member that git archive does not write")
            # None is documented for "do not set it": a commit can have a date the disk refuses
            member.mtime = None  # pyright: ignore[reportAttributeAccessIssue]
            self.members.append(member)
        _check_end(tar)
        if not self.top:
            raise GitHubError("the archive has not one top-level directory")

    def tree(self) -> dict[str, TreeEntry]:
        """The files, the links and the empty folders, which can be submodules, by path."""
        parents = {""}
        for path in (*self.entries, *self.folders):
            while (path := os.path.dirname(path)) not in parents:
                parents.add(path)
        if self.entries.keys() & (parents | self.folders):
            raise _unsafe("a file and a directory of one name")
        if _Links(self.links, self.entries).lead_to_a_file_as_a_directory():
            raise _unsafe("link that extraction would change")
        empty = dict.fromkeys(self.folders - parents, TreeEntry(SUBMODULE, None))
        return {**self.entries, **empty}

    def explain(self, error: Exception) -> bool:
        """Whether ``error``, raised while the archive was extracted, comes from its own links.

        No error blames the commit by itself. For these the data filter follows the links that
        are already on disk, and the names in the archive show whether that can work.
        """
        by_links = isinstance(error, RecursionError) or (
            isinstance(error, OSError) and error.errno in {errno.ELOOP, errno.ENOTDIR}
        )
        return by_links and _Links(self.links, self.entries).lead_nowhere()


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
        return TreeEntry(SYMLINK, _blob_id((text,), len(text)))
    with open(path, "rb") as file:
        blob_id = _blob_id(_chunks(file), info.st_size)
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


def _check_tree(found: Mapping[str, TreeEntry], expected: Mapping[str, TreeEntry]) -> None:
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

    ``dest`` must not exist. The archive's single top-level directory becomes ``dest``, once the
    archive and then the tree on disk were found to hold exactly ``expected``: the commit's files,
    symbolic links and submodules by path. On any failure neither ``dest`` nor the staging
    directory next to it remains, unless removing them fails too, which is logged.

    Raises ``TreeRefusedError`` when the commit is known to be the cause (see the module's text),
    and a plain ``GitHubError`` for everything else that goes wrong while the tree is made.
    """
    if dest.exists() or dest.is_symlink():
        raise GitHubError("the destination already exists")
    dest.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{dest.name}-staging-", dir=dest.parent))
    contents = _Contents()
    try:
        with tarfile.open(archive, mode="r:gz") as tar:
            contents.read(tar, max_members, max_bytes)
            _check_tree(contents.tree(), expected)
            tar.extractall(staging, members=contents.members, filter="data")
        root = staging / contents.top
        if _tree_on_disk(root, contents.links) != expected:
            raise GitHubError("the tree on disk is not the one in the archive")
        root.rename(dest)
        staging.rmdir()
    except Exception as exc:
        refusal = _refusal(exc, contents, archive, 2 * max_bytes)
        _cleanup(staging, dest)
        # raised without the cause: its text can name files
        if refusal:
            raise refusal from None
        if isinstance(exc, GitHubError) and not isinstance(exc, TreeRefusedError):
            raise
        raise GitHubError("the archive could not be extracted") from None
    return dest


def _refusal(
    error: Exception, contents: _Contents, archive: Path, max_bytes: int
) -> TreeRefusedError | None:
    """The refusal to raise for ``error`` if the archive itself shows that the commit caused it."""
    try:
        refusal = error if isinstance(error, TreeRefusedError) else None
        if contents.explain(error):
            refusal = _unsafe("links that lead nowhere")
        # a damaged download can look like a difference, or like any name or link
        return refusal if refusal and _is_whole(archive, max_bytes) else None
    except Exception:  # a stop signal, for example, is not the commit's fault
        return None


def _cleanup(staging: Path, dest: Path) -> None:
    """Remove what was written. It never raises: the caller is about to say why it stopped, and
    another error in its place would turn a refusal into something that is tried again."""
    for path in (staging, dest):
        try:
            _remove_tree(path)
        except Exception as exc:
            _log.error("tree not removed error=%s", type(exc).__name__)
