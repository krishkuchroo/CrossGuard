"""Bounded extraction of a repository tarball.

A pull request's tree is untrusted: file names, link targets and sizes are all chosen by its
author. The archive is read once from start to end before anything is written, extraction uses the
standard library's ``data`` filter, and the tree appears at its destination only when all of it was
extracted inside the limits. No ``git`` binary and no child process is involved.

The archive is not taken as the commit's content either. ``git archive`` obeys the
``.gitattributes`` inside the commit it archives, so the author of that commit can leave files
out (``export-ignore``) or have their bytes rewritten (``export-subst``, ``ident``, ``eol``). It is
therefore compared with the commit's own tree listing, which no file in the commit can change. What
those attributes can have caused, a hidden entry or other bytes in a file, is fetched by its blob
id, a limited number of them, and then read and written like a second archive. In the two together:

* a file must be there with the listed blob id and the listed executable bit;
* a symbolic link must be a link whose target text has the listed blob id. The ``data`` filter
  tidies a target when it writes it (``./a`` becomes ``a``). A text for which that would lead to
  another place is refused: ``a/../b``, an empty one, and ``f/`` where ``f`` is a file;
* a submodule must be an empty directory. Its content is in another repository: it is not
  downloaded, not compared and not scanned;
* a directory counts only through what is in it, as in git; an extra empty one is a difference.

The comparison is made twice: before anything is written, and with the tree on disk afterwards.
Nothing is scanned that does not match in both.

Nothing here blames the commit. A damaged download or a faulty disk can look like any difference, so
every fault is a plain ``GitHubError``, which can be tried again. A review that never gets through
ends after a few attempts as one that could not be finished. In each case there is no tree at the
destination.
"""

from __future__ import annotations

import hashlib
import io
import logging
import os
import shutil
import stat
import tarfile
import tempfile
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import IO, Final

from .github_port import GitHubError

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

MAX_RESTORED: Final = 100
MAX_RESTORED_BYTES: Final = 10 * 1024 * 1024
"""What is fetched entry by entry for one tree. A review that never gets through names both."""

FILE: Final = "100644"
EXECUTABLE: Final = "100755"
SYMLINK: Final = "120000"
SUBMODULE: Final = "160000"


@dataclass(frozen=True)
class TreeEntry:
    """What a commit holds at one path: git's mode, and the blob id unless it is a submodule."""

    mode: str
    blob_id: str | None


Fetch = Callable[[str, int], bytes | None]
"""The blob with this id, already checked against it, or ``None`` if it has more than this many
bytes. Any other failure raises ``GitHubError``."""


def _unsafe(reason: str) -> GitHubError:
    return GitHubError(f"unsafe or oversized archive ({reason})")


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


def git_blob_id(chunks: Iterable[bytes], size: int) -> str:
    # git's own object id, and the only digest of a file that GitHub's listing gives
    digest = hashlib.sha1(b"blob %d\x00" % size, usedforsecurity=False)
    for chunk in chunks:
        digest.update(chunk)
    return digest.hexdigest()


def _chunks(file: IO[bytes]) -> Iterator[bytes]:
    return iter(lambda: file.read(1024 * 1024), b"")


@dataclass
class _Contents:
    """What archives hold, read from them alone. Paths start below its top folder."""

    top: str = ""
    size: int = 0
    count: int = 0
    entries: dict[str, TreeEntry] = field(default_factory=dict[str, TreeEntry])
    links: dict[str, str] = field(default_factory=dict[str, str])
    folders: set[str] = field(default_factory=set[str])

    def read(self, tar: tarfile.TarFile, max_members: int, max_bytes: int) -> list[tarfile.TarInfo]:
        """Read ``tar`` from start to end and add what it holds; the result is what to extract.

        The limits are for all archives together, and are checked before a member is read.
        """
        members: list[tarfile.TarInfo] = []
        for member in tar:
            if self.count >= max_members:
                raise _unsafe("too many members")
            self.count += 1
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
                self.entries[path] = TreeEntry(SYMLINK, git_blob_id((text,), len(text)))
            elif member.isreg():
                self.size += member.size
                if self.size > max_bytes:
                    raise _unsafe("too many bytes")
                file = tar.extractfile(member)
                assert file is not None  # only for a member that is no file
                mode = EXECUTABLE if member.mode & stat.S_IXUSR else FILE
                self.entries[path] = TreeEntry(mode, git_blob_id(_chunks(file), member.size))
            else:
                raise GitHubError("a member that git archive does not write")
            # None is documented for "do not set it": a commit can have a date the disk refuses
            member.mtime = None  # pyright: ignore[reportAttributeAccessIssue]
            members.append(member)
        if not self.top:
            raise GitHubError("the archive has not one top-level directory")
        return members

    def tree(self) -> dict[str, TreeEntry]:
        """The files, the links and the empty folders, which can be submodules, by path."""
        parents = {""}
        for path in (*self.entries, *self.folders):
            while (path := os.path.dirname(path)) not in parents:
                parents.add(path)
        if self.entries.keys() & (parents | self.folders):
            raise _unsafe("a file and a directory of one name")
        empty = dict.fromkeys(self.folders - parents, TreeEntry(SUBMODULE, None))
        return {**self.entries, **empty}


def _same_target(path: str, link_text: str, target: str) -> bool:
    """Whether the link at ``path``, on disk with ``target``, leads where ``link_text`` leads."""
    # PurePosixPath drops "." and empty parts and keeps "..", but it reads "" as "."
    if not link_text or PurePosixPath(link_text) != PurePosixPath(target):
        return False
    if link_text.rpartition("/")[2] not in {"", "."}:
        return True
    # "f/" and "f/." work for a directory only, "f" for a file too
    try:
        return stat.S_ISDIR(os.stat(path).st_mode)
    except FileNotFoundError:  # any other error does not say where the link leads
        return True


def _entry_on_disk(path: str, info: os.stat_result, link_text: str | None) -> TreeEntry:
    if stat.S_ISLNK(info.st_mode):
        target = os.readlink(path)
        if link_text is not None and _same_target(path, link_text, target):
            target = link_text
        text = os.fsencode(target)
        return TreeEntry(SYMLINK, git_blob_id((text,), len(text)))
    with open(path, "rb") as file:
        blob_id = git_blob_id(_chunks(file), info.st_size)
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


def _to_restore(
    found: Mapping[str, TreeEntry], expected: Mapping[str, TreeEntry]
) -> dict[str, TreeEntry]:
    """What a ``.gitattributes`` can have left out of the archive or rewritten in it, by path.

    It hides an entry of any kind (``export-ignore``) or changes the bytes of a file, never more.
    Empty if there is any other difference: that tree is refused whatever is fetched for it.
    """
    # git keeps the folder of a hidden file: what looks like an extra empty one may be filled
    if any(found[path].mode != SUBMODULE for path in found.keys() - expected.keys()):
        return {}
    wanted: dict[str, TreeEntry] = {}
    for path, entry in expected.items():
        there = found.get(path)
        if there == entry:
            continue
        if there is not None and (there.mode != entry.mode or entry.mode == SYMLINK):
            return {}
        wanted[path] = entry
    return wanted


def _too_much() -> GitHubError:
    return GitHubError("too many files to fetch one by one")


def _archive_of(top: str, wanted: Mapping[str, TreeEntry], fetch: Fetch) -> io.BytesIO:
    """A tar with the entries ``wanted`` under the directory ``top``, their content from ``fetch``.

    Written as an archive so that its members pass the checks that GitHub's own members pass.
    """
    if len(wanted) > MAX_RESTORED:
        raise _too_much()
    left = MAX_RESTORED_BYTES
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for path, entry in wanted.items():
            member = tarfile.TarInfo(f"{top}/{path}")
            data = b""
            if entry.blob_id is None:
                member.type, member.mode = tarfile.DIRTYPE, 0o755
            else:
                fetched = fetch(entry.blob_id, left)
                if fetched is None:
                    raise _too_much()
                left -= len(fetched)
                if entry.mode == SYMLINK:
                    member.type, member.linkname = tarfile.SYMTYPE, os.fsdecode(fetched)
                else:
                    member.mode = 0o755 if entry.mode == EXECUTABLE else 0o644
                    member.size, data = len(fetched), fetched
            tar.addfile(member, io.BytesIO(data))
    out.seek(0)
    return out


def _check_tree(found: Mapping[str, TreeEntry], expected: Mapping[str, TreeEntry]) -> None:
    missing = len(expected.keys() - found.keys())
    unexpected = len(found.keys() - expected.keys())
    different = sum(found[path] != expected[path] for path in expected.keys() & found.keys())
    if missing or unexpected or different:
        # counts only: the paths are the author's text
        raise GitHubError(
            "the archive does not match its commit"
            f" ({missing} missing, {unexpected} unexpected, {different} different)"
        )


def extract_tarball(
    archive: Path,
    dest: Path,
    expected: Mapping[str, TreeEntry],
    fetch: Fetch | None = None,
    *,
    max_members: int = MAX_MEMBERS,
    max_bytes: int = MAX_BYTES,
) -> Path:
    """Extract the gzip tarball ``archive`` so that ``dest`` holds the tree directly.

    ``dest`` must not exist. The archive's single top-level directory becomes ``dest``, once the
    archive and then the tree on disk were found to hold exactly ``expected``: the commit's files,
    symbolic links and submodules by path. On any failure neither ``dest`` nor the staging
    directory next to it remains, unless removing them fails too, which is logged.

    With ``fetch``, what ``_to_restore`` finds is fetched by blob id first, at most
    ``MAX_RESTORED`` entries and ``MAX_RESTORED_BYTES``. Both comparisons are the same either way.

    Raises a plain ``GitHubError`` for whatever goes wrong with the tree: nothing here blames the
    commit. An ``OSError`` passes through if the staging directory cannot be made.
    """
    if dest.exists() or dest.is_symlink():
        raise GitHubError("the destination already exists")
    dest.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{dest.name}-staging-", dir=dest.parent))
    contents = _Contents()
    try:
        with tarfile.open(archive, mode="r:gz") as tar, ExitStack() as opened:
            sources = [(tar, contents.read(tar, max_members, max_bytes))]
            wanted = _to_restore(contents.tree(), expected) if fetch else {}
            if fetch and wanted:
                second = _archive_of(contents.top, wanted, fetch)
                more = opened.enter_context(tarfile.open(fileobj=second))
                sources.append((more, contents.read(more, max_members, max_bytes)))
            _check_tree(contents.tree(), expected)
            for source, members in sources:
                source.extractall(staging, members=members, filter="data")
        root = staging / contents.top
        if _tree_on_disk(root, contents.links) != expected:
            raise GitHubError("the tree on disk is not the one in the archive")
        root.rename(dest)
        staging.rmdir()
    except Exception as exc:
        # the text of an error raised here is fixed or counts; that of any other can name files
        known = isinstance(exc, GitHubError)
        _log.warning("tree not used reason=%s", exc if known else type(exc).__name__)
        _cleanup(staging, dest)
        if known:
            raise
        raise GitHubError("the archive could not be extracted") from None
    return dest


def _cleanup(staging: Path, dest: Path) -> None:
    """Remove what was written. It never raises: the caller is about to say why it stopped."""
    for path in (staging, dest):
        try:
            _remove_tree(path)
        except Exception as exc:
            _log.error("tree not removed error=%s", type(exc).__name__)
