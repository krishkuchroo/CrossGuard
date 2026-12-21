"""What changed between two commits: which paths, whether they can be stored, and their digest."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Final

from ..errors import DataError
from ..export import safe_path
from ..git import BareRepository, ChangedPath
from .lock import CveEntry, SelectionCriteria

# The absent side of an addition or a deletion, and a submodule, which names a commit.
_MODES_WITHOUT_BLOB: Final = frozenset({"000000", "160000"})
# A side of a change that is a regular file, or absent.
_MODES_OF_A_FILE: Final = frozenset({"000000", "100644", "100755"})


class ChangeNotStored(DataError):
    """The change has a path or a size that this tool does not store."""


@dataclass(frozen=True)
class FileChange:
    """One changed path that passed the path check."""

    status: str
    old_mode: str
    new_mode: str
    old_oid: str
    new_oid: str
    path: str


def check_paths(changes: Sequence[ChangedPath]) -> list[FileChange]:
    """The changes with their paths as text, when every path is a plain relative one."""
    checked: list[FileChange] = []
    for change in changes:
        try:
            path = safe_path(change.path)
        except DataError as error:
            raise ChangeNotStored(str(error)) from None
        checked.append(
            FileChange(
                status=change.status,
                old_mode=change.old_mode,
                new_mode=change.new_mode,
                old_oid=change.old_oid,
                new_oid=change.new_oid,
                path=path,
            )
        )
    return checked


def is_python_source(path: str, criteria: SelectionCriteria) -> bool:
    """A Python file that is not a test, documentation or an example, going by its path."""
    *directories, name = path.split("/")
    return (
        name.endswith(criteria.python_file_suffix)
        and not any(directory in criteria.excluded_directories for directory in directories)
        and not any(fnmatchcase(name, pattern) for pattern in criteria.excluded_file_names)
    )


def python_sources(changes: Sequence[FileChange], criteria: SelectionCriteria) -> list[FileChange]:
    """The changed files that are Python source. A link or a submodule of such a name is not one."""
    return [
        change
        for change in changes
        if is_python_source(change.path, criteria)
        and {change.old_mode, change.new_mode} <= _MODES_OF_A_FILE
    ]


def is_modification(change: FileChange) -> bool:
    """The file was there before with other content. A change of its mode alone is not enough."""
    return change.status == "M" and change.old_oid != change.new_oid


def incomplete_fixes(
    fixes: Sequence[tuple[CveEntry, Sequence[FileChange]]], criteria: SelectionCriteria
) -> set[str]:
    """The GHSA ids of the fixes that leave a file as another advisory of the set found it.

    A later advisory can be about what an earlier fix left open. The version of a Python source file
    that the later fix replaces is a vulnerable one, so a change that ends in it is not clean. Whole
    versions are compared: when a commit between the two touched the file, this does not see it.
    """
    vulnerable: defaultdict[tuple[str, str, str], set[str]] = defaultdict(set)
    for entry, changes in fixes:
        for change in python_sources(changes, criteria):
            if is_modification(change):
                vulnerable[entry.repo, change.path, change.old_oid].add(entry.ghsa_id)
    return {
        entry.ghsa_id
        for entry, changes in fixes
        for change in changes
        if vulnerable.get((entry.repo, change.path, change.new_oid), set()) - {entry.ghsa_id}
    }


def _blobs(change: FileChange) -> tuple[str | None, str | None]:
    """The blob before and after, where there is one."""
    return (
        None if change.old_mode in _MODES_WITHOUT_BLOB else change.old_oid,
        None if change.new_mode in _MODES_WITHOUT_BLOB else change.new_oid,
    )


def _all_blobs(changes: Sequence[FileChange]) -> set[str]:
    return {oid for change in changes for oid in _blobs(change) if oid is not None}


def fetch_change(
    repository: BareRepository, changes: Sequence[FileChange], criteria: SelectionCriteria
) -> None:
    """Fetch both sides of every changed file, and refuse sizes over the limits.

    The server does not say the sizes beforehand. They are checked before any content is read.
    """
    oids = _all_blobs(changes)
    repository.fetch_blobs(oids)
    sizes = repository.blob_sizes(oids).values()
    if max(sizes, default=0) > criteria.max_blob_bytes or sum(sizes) > criteria.max_change_bytes:
        raise ChangeNotStored("the changed files are over the size limits")


def change_digest(repository: BareRepository, changes: Sequence[FileChange]) -> str:
    """SHA-256 over one line ``<status> <old> <new> <path>`` per change, sorted by path bytes.

    ``<old>`` and ``<new>`` are the SHA-256 of the file bytes, or ``-`` where there is no file. The
    text of a diff is not used, because it depends on the version and the settings of git.
    """
    digests = {
        oid: hashlib.sha256(data).hexdigest()
        for oid, data in repository.read_blobs(_all_blobs(changes))
    }
    manifest = hashlib.sha256()
    for change in sorted(changes, key=lambda change: change.path.encode("utf-8")):
        old, new = ("-" if oid is None else digests[oid] for oid in _blobs(change))
        manifest.update(f"{change.status} {old} {new} {change.path}\n".encode())
    return manifest.hexdigest()
