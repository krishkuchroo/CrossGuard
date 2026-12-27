"""What Gitleaks is handed, so that it reads every file but a real archive.

Gitleaks 8.30.1 passes over a file without a word on two grounds that the
author of a pull request chooses. Its name: the suffix of an archive anywhere
in it is enough, so ``conf.zip.py`` and ``index.browser.js`` (for ``.br``) are
not read. And its first bytes: a Python file that starts with ``MZ = 1`` passes
for a Windows program. It looks at them again for each block it reads until it
has seen the end of a line. This was read in the source of that version and
tried with it.

So the copy of such a file gets a name without the suffix and empty lines in
front, and a result is written back to the real path and line (``Copies``). A
real archive, told by its content alone, is not handed over: what it holds
cannot be read here, and the scan stage says so.

Anchor: a copy is checked again after each change, and the checks read the
bytes and the name that Gitleaks gets. A file that fits none of them is handed
over as it is.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from .model import FileEvidence, Target, gitleaks_allowlisted

ARCHIVE: Final = "archive"
"""The reason on the evidence of a file that is a real archive."""

NOT_HANDED_OVER: Final = "not-handed-over"
"""The reason when a copy under another name could not be written."""

_SUFFIX: Final = r"\.(?=(?:7z|br|bz2|gz|lz4|rar|s2|sz|tar|xz|zip|zst|zz)|(?:lz|mz)\Z)"
_ARCHIVE_SUFFIX: Final = re.compile(_SUFFIX, re.IGNORECASE)

_ARCHIVE_START: Final = re.compile(
    rb"PK(?:\x03\x04|\x05\x06|\x07\x08)"  # zip
    rb"|\x1f[\x8b\x9d\xa0]"  # gzip, compress
    rb"|BZh[1-9](?:1AY&SY|\x17rE8P\x90)"  # bzip2
    rb"|\xfd7zXZ\x00|7z\xbc\xaf\x27\x1c|Rar!\x1a\x07"
    rb"|\x28\xb5\x2f\xfd|[\x50-\x5f]\x2a\x4d\x18"  # zstandard
    rb"|\x04\x22\x4d\x18|\x02\x21\x4c\x18|LZIP[\x00\x01]"  # lz4, lzip
    rb"|\xff\x06\x00\x00(?:sNaPpY|S2sTwO|MinLz)"
    rb"|\x5d\x00\x00|\x89LZO\x00"  # lzma, lzop
    rb"|MSCF\x00{4}|ISc\(|!<arch>\n|\xed\xab\xee\xdb|xar!\x00"  # cab, ar, rpm, xar
)
_TAR_MAGIC: Final = (b"ustar\x00", b"ustar  \x00")
_ZIP_END: Final = b"PK\x05\x06"
_ZIP_END_BYTES: Final = 22
_ZIP_COMMENT_BYTES: Final = 65_535

_PROGRAM_START: Final = re.compile(
    rb"(?:\xef\xbb\xbf)?%PDF|%!|MZ|BZh|LZIP|SQLi|!<arch>|Cr24|[CF]WS|MSCF|ISc\(|\{\\rtf|PAR1"
    rb"|NES\x1a|de[xy]\n|wOF[F2]|OTTO|PK|Rar!|7z\xbc|(?!\xef\xbb\xbf)[^\x09\x0a\x0c\x0d\x20-\x7e]"
)
"""Starts Gitleaks may take for a program, a document or an archive and then
does not read the file. Wider than its own list: every first byte that is no
plain text is in it."""


_FIRST_LINE_BYTES: Final = 4_096
"""A file whose first line is longer gets an empty line in front."""


_NAME_TRIES: Final = 32


def named_like_archive(path: str) -> bool:
    """Whether Gitleaks passes over ``path`` for its name; the directory does not count."""
    return _ARCHIVE_SUFFIX.search(path.rpartition("/")[2]) is not None


def is_archive(data: bytes) -> bool:
    """Whether ``data`` is an archive or compressed, told by its own marks: the
    start of the file, the header of a tar, or the end record of a zip, which
    may have anything in front. Brotli and zlib have no such mark."""
    if _ARCHIVE_START.match(data) or data.startswith(_TAR_MAGIC, 257):
        return True
    if data.startswith(b"CD001", 32_769):
        return True
    end = data.rfind(_ZIP_END, max(0, len(data) - _ZIP_END_BYTES - _ZIP_COMMENT_BYTES))
    return end >= 0 and end + _ZIP_END_BYTES <= len(data)


def _is_text(data: bytes) -> bool:
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return b"\x00" not in data


def _passed_over(data: bytes) -> bool:
    """Whether Gitleaks may take ``data`` for something it does not read. The
    marks that do not stand at the start are those of tar, DICOM, a disk image
    and an embedded font. After a long first line any block could start with
    one."""
    return bool(
        _PROGRAM_START.match(data)
        or data.startswith(b"ustar", 257)
        or data.startswith(b"DICM", 128)
        or data[34:36] == b"LP"
        or (len(data) > _FIRST_LINE_BYTES and b"\n" not in data[:_FIRST_LINE_BYTES])
        or any(data.startswith(b"CD001", at) for at in (32_769, 34_817, 36_865))
    )


@dataclass(frozen=True)
class Copy:
    """A file under another name in the workspace, with empty lines in front."""

    path: str
    """The real path."""
    shift: int
    """How many lines were put in front."""


@dataclass(frozen=True)
class Handover:
    """What is in the workspace. ``copies`` has the changed copies by the path
    they have there; every other target is there under its own path."""

    targets: tuple[Target, ...]
    refused: tuple[FileEvidence, ...]
    copies: Mapping[str, Copy]


def _neutral_name(path: str, taken: set[str]) -> str | None:
    """``path`` with a file name Gitleaks reads and no other target has; None
    when ``_NAME_TRIES`` names were all in use. The directory and what follows
    the last dot stay, since a rule can go by them."""
    parent, slash, name = path.rpartition("/")
    name = _ARCHIVE_SUFFIX.sub("_", name)
    for tried in range(_NAME_TRIES):
        given = f"{parent}{slash}{'_' * tried}{name}"
        if given.casefold() not in taken:
            return given
    return None


def _taken(targets: Sequence[Target]) -> set[str]:
    """Every path in the workspace, directories too, in one case."""
    taken: set[str] = set()
    for target in targets:
        parts = target.path.casefold().split("/")
        taken.update("/".join(parts[:end]) for end in range(1, len(parts) + 1))
    return taken


def hand_over(tree: Path, targets: Sequence[Target]) -> Handover:
    """Change the copies of ``targets`` in ``tree`` so that Gitleaks reads them.

    A path that its default allowlist hides is left alone: that gap is stated
    in the ledger. A real archive is taken out, and so is a file with the name
    of an archive that is not text, since it may be compressed in a way that
    leaves no mark, as brotli does.
    """
    kept: list[Target] = []
    refused: list[FileEvidence] = []
    copies: dict[str, Copy] = {}
    taken = _taken(targets)
    for target in targets:
        if gitleaks_allowlisted(target.path):
            kept.append(target)
            continue
        place = tree.joinpath(*target.path.split("/"))
        data = place.read_bytes()
        named = named_like_archive(target.path)
        if is_archive(data) or (named and not _is_text(data)):
            place.unlink()
            refused.append(FileEvidence(target.path, False, ARCHIVE))
            continue
        if not named and not _passed_over(data):
            kept.append(target)
            continue
        shift = 0
        while _passed_over(data) or not shift:
            data, shift = b"\n" + data, shift + 1
        path = _neutral_name(target.path, taken) if named else target.path
        try:
            place.unlink()
            if path is None:
                raise FileExistsError
            tree.joinpath(*path.split("/")).write_bytes(data)
        except OSError:
            refused.append(FileEvidence(target.path, False, NOT_HANDED_OVER))
            continue
        taken.add(path.casefold())
        copies[path] = Copy(target.path, shift)
        kept.append(target)
    return Handover(tuple(kept), tuple(refused), copies)
