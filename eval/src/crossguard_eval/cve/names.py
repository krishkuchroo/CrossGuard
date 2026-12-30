"""Whether the files of a commit can be told apart on every file system."""

from __future__ import annotations

from pathlib import PurePosixPath
from unicodedata import normalize

from ..errors import DataError
from ..export import Listing
from ..untrusted import shown


def require_distinct_names(listing: Listing) -> None:
    """Refuse a tree that a file system which ignores letter case or Unicode form cannot hold.

    A run would stop in the middle at such a tree, and on some machines only.
    """
    files = [path for same in listing.paths_of.values() for path in same]
    folders = {str(folder) for path in files for folder in PurePosixPath(path).parents}
    seen: dict[str, str] = {}
    for name in sorted([*files, *folders]):
        # macOS also takes a letter with an accent for the letter and the accent.
        key = normalize("NFC", normalize("NFC", name).casefold())
        other = seen.get(key)
        if other is not None:
            raise DataError(f"{shown(other)} and {shown(name)} are one name to some file systems")
        seen[key] = name
