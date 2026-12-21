"""What changed between two commits: which paths, whether they can be stored, and their digest."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Final

from ..errors import DataError
from ..export import safe_path
from ..git import BareRepository, ChangedPath
from .lock import SelectionCriteria

# The absent side of an addition or a deletion, and a submodule, which names a commit.
_MODES_WITHOUT_BLOB: Final = frozenset({"000000", "160000"})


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


def is_modification(change: FileChange) -> bool:
    """The file was there before with other content. A change of its mode alone is not enough."""
    return change.status == "M" and change.old_oid != change.new_oid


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
