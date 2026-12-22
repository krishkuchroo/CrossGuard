"""Write the files of a commit to a directory, without a checkout.

git never writes a file here. Paths, modes and sizes come from the download, so each is checked
before the first file is written.
"""

from __future__ import annotations

import hashlib
import os
from collections import defaultdict
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Final

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from .errors import CacheError, DataError
from .git import BareRepository
from .untrusted import shown

Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Count = Annotated[int, Field(ge=0)]

# The modes of a regular file, which are the entries that an export writes.
FILE_MODES: Final = frozenset({"100644", "100755"})
_SYMLINK_MODE: Final = "120000"
_SUBMODULE_MODE: Final = "160000"


@dataclass(frozen=True)
class ExportLimits:
    """The largest export that is accepted; a size equal to a limit still is."""

    max_file_bytes: int = 64 * 2**20
    max_total_bytes: int = 512 * 2**20
    max_files: int = 50_000


DEFAULT_LIMITS: Final = ExportLimits()


class ExportStats(BaseModel):
    """What an export holds. Pins and fetch records store it."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    tree_sha256: Sha256
    file_count: Count
    total_bytes: Count
    skipped_symlinks: Count
    skipped_submodules: Count


def safe_path(raw: bytes) -> str:
    """A downloaded path as text, when it names a file below the export directory."""
    try:
        path = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise DataError(f"path is not UTF-8: {shown(raw)}") from None
    # A line break in a path would make two different exports share one digest manifest.
    if "\\" in path or any(char < " " or char == "\x7f" for char in path):
        raise DataError(f"path holds a character that is not allowed: {shown(path)}")
    # An empty path, a leading slash and a double slash all give an empty segment.
    if any(part in {"", ".", ".."} or part.lower() == ".git" for part in path.split("/")):
        raise DataError(f"path is not a plain relative path: {shown(path)}")
    return path


def write_file(root: Path, path: str, data: bytes) -> None:
    """Write one new file below ``root``, never executable, never over another file."""
    target = root / safe_path(path.encode("utf-8", "surrogateescape"))
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as file:
            file.write(data)
            os.fchmod(file.fileno(), 0o644)
    except (FileExistsError, NotADirectoryError):
        # Also two names that differ only in letter case, where the file system ignores case.
        raise DataError(f"two paths of the export are the same file: {shown(path)}") from None
    except OSError as error:
        # A name that is too long for this file system, or no space left.
        raise CacheError(f"cannot write {shown(path)}: {error.strerror}") from error


def tree_digest(files: Mapping[str, str]) -> str:
    """SHA-256 over one line ``<sha256 of the bytes>  <path>`` per file, sorted by path bytes."""
    manifest = hashlib.sha256()
    for path in sorted(files, key=lambda path: path.encode("utf-8")):
        manifest.update(f"{files[path]}  {path}\n".encode())
    return manifest.hexdigest()


def _files_below(directory: Path) -> Iterator[Path]:
    for entry in sorted(directory.iterdir()):
        if entry.is_symlink():
            raise DataError(f"a link is in the exported tree: {shown(str(entry))}")
        if entry.is_dir():
            yield from _files_below(entry)
        elif entry.is_file():
            yield entry
        else:
            raise DataError(f"neither a file nor a directory: {shown(str(entry))}")


def digest_tree(root: Path) -> tuple[str, int, int]:
    """The tree digest, file count and byte count of a directory as it is on disk now."""
    if root.is_symlink() or not root.is_dir():
        raise DataError(f"not a directory: {root}")
    digests: dict[str, str] = {}
    total = 0
    for file_path in _files_below(root):
        path = safe_path(os.fsencode(file_path.relative_to(root)))
        with file_path.open("rb") as file:
            digests[path] = hashlib.file_digest(file, "sha256").hexdigest()
            total += file.tell()
    return tree_digest(digests), len(digests), total


@dataclass(frozen=True)
class Listing:
    """The regular files of a commit that an export writes, and how many entries it leaves out."""

    # By blob id, because files with the same content share one.
    paths_of: Mapping[str, tuple[str, ...]]
    file_count: int
    skipped_symlinks: int
    skipped_submodules: int


def list_export(
    repository: BareRepository,
    commit: str,
    paths: Sequence[str] = (),
    limits: ExportLimits = DEFAULT_LIMITS,
) -> Listing:
    """The wanted paths of a commit, or all of it, when every path and mode can be exported."""
    entries = repository.list_tree(commit, paths)
    listed = {safe_path(entry.path): entry for entry in entries}
    if len(listed) != len(entries):
        raise DataError("a path is listed twice in the tree")
    for wanted in paths:
        # git says nothing about a wanted path that is not there.
        folder = wanted.rstrip("/") + "/"
        if not any(path == wanted or path.startswith(folder) for path in listed):
            raise DataError(f"path is not in the commit: {shown(wanted)}")

    symlinks = submodules = 0
    paths_of: defaultdict[str, list[str]] = defaultdict(list)
    for path, entry in listed.items():
        if entry.mode == _SYMLINK_MODE:
            symlinks += 1
        elif entry.mode == _SUBMODULE_MODE:
            submodules += 1
        elif entry.mode in FILE_MODES:
            paths_of[entry.oid].append(path)
        else:
            raise DataError(f"mode {entry.mode} is not known: {shown(path)}")
    file_count = sum(len(same) for same in paths_of.values())
    if file_count > limits.max_files:
        raise DataError(f"{file_count} files, over the limit of {limits.max_files}")
    return Listing(
        paths_of={oid: tuple(same) for oid, same in paths_of.items()},
        file_count=file_count,
        skipped_symlinks=symlinks,
        skipped_submodules=submodules,
    )


def check_sizes(
    repository: BareRepository, listing: Listing, limits: ExportLimits = DEFAULT_LIMITS
) -> int:
    """The total size of the listed files, when all are stored and within the limits.

    Uses no network: a file that is not stored is an ``ObjectMissing``.
    """
    sizes = repository.blob_sizes(listing.paths_of)
    total = 0
    for oid, same in listing.paths_of.items():
        if sizes[oid] > limits.max_file_bytes:
            raise DataError(
                f"{shown(same[0])} has {sizes[oid]} bytes, over the limit of "
                f"{limits.max_file_bytes} for one file"
            )
        total += sizes[oid] * len(same)
    if total > limits.max_total_bytes:
        raise DataError(f"{total} bytes, over the limit of {limits.max_total_bytes} in total")
    return total


def _write_listing(
    repository: BareRepository, listing: Listing, total_bytes: int, dest: Path
) -> ExportStats:
    digests: dict[str, str] = {}
    dest.mkdir(parents=True, exist_ok=True)
    for oid, data in repository.read_blobs(listing.paths_of):
        digest = hashlib.sha256(data).hexdigest()
        for path in listing.paths_of[oid]:
            write_file(dest, path, data)
            digests[path] = digest
    return ExportStats(
        tree_sha256=tree_digest(digests),
        file_count=listing.file_count,
        total_bytes=total_bytes,
        skipped_symlinks=listing.skipped_symlinks,
        skipped_submodules=listing.skipped_submodules,
    )


def export_tree(
    repository: BareRepository,
    commit: str,
    paths: Sequence[str],
    dest: Path,
    limits: ExportLimits = DEFAULT_LIMITS,
) -> ExportStats:
    """Fetch the wanted paths of a commit, or all of it, and write them below ``dest``."""
    listing = list_export(repository, commit, paths, limits)
    repository.fetch_blobs(listing.paths_of)
    return _write_listing(repository, listing, check_sizes(repository, listing, limits), dest)


def export_stored_tree(
    repository: BareRepository, commit: str, dest: Path, limits: ExportLimits = DEFAULT_LIMITS
) -> ExportStats:
    """Write all files of a commit that were fetched before below ``dest``. Uses no network."""
    listing = list_export(repository, commit, limits=limits)
    return _write_listing(repository, listing, check_sizes(repository, listing, limits), dest)
