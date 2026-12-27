"""What Gitleaks is handed, so that it reads every file but a real archive.

Gitleaks 8.30.1 passes over a file without a word on two grounds that the
author of a pull request chooses. Its name: the suffix of an archive anywhere
in it is enough, so ``conf.zip.py`` and ``index.browser.js`` (for ``.br``) are
not read. And its first bytes: a Python file that starts with ``MZ = 1`` passes
for a Windows program. It looks at them again for each block it reads until it
has seen the end of a line. This was read in the source of that version and
tried with it.

So the copy of such a file gets another name (``_copy_name``) and empty lines in
front, and a result is written back to the real path and line (``Copy``). What
is a real archive is told by its content: its members cannot be read here, and
the scan stage says so. It is handed over all the same, since it can be a text
with the mark of an archive, and a secret in it must be named.

Anchor: the checks read the bytes and the name that Gitleaks gets. A copy's name
is made from the real path alone and is one that no entry of the default branch
is about, so a decision made there for another file does not reach it. A name
that is in use is never written over.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from .model import FileEvidence, Target, gitleaks_allowlisted

ARCHIVE: Final = "archive"
"""The reason on the evidence of a file whose members were not read: a real
archive, or bytes under a name that ends in ``.br``."""

NOT_HANDED_OVER: Final = "not-handed-over"
"""The reason when a copy under another name could not be written."""

_SUFFIX: Final = r"\.(?=(?:7z|br|bz2|gz|lz4|mz|rar|s2|sz|tar|xz|zip|zst|zz)|lz\Z)"
_ARCHIVE_SUFFIX: Final = re.compile(_SUFFIX, re.IGNORECASE)

_NO_MARK: Final = ".br"

_ARCHIVE_START: Final = re.compile(
    rb"PK(?:\x03\x04|\x05\x06|\x07\x08)"  # zip
    rb"|\x1f[\x8b\x9d\xa0]"  # gzip, compress
    rb"|BZh[1-9](?:1AY&SY|\x17rE8P\x90)"  # bzip2
    rb"|\xfd7zXZ\x00|7z\xbc\xaf\x27\x1c|Rar!\x1a\x07"
    rb"|\x28\xb5\x2f\xfd|[\x50-\x5f]\x2a\x4d\x18"  # zstandard
    rb"|\x04\x22\x4d\x18|\x02\x21\x4c\x18|LZIP[\x00\x01]"  # lz4, lzip
    rb"|\xff\x06\x00\x00(?:sNaPpY|S2sTwO|MinLz)"
    rb"|\x89LZO\x00"  # lzop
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

_HEAD_BYTES: Final = 40_000
"""More than the start of a file that ``_passed_over`` reads."""

_SMALL_BYTES: Final = 10_000_000
"""An archive up to this size is always read as text too, which takes Gitleaks
a second or two; a larger one only when it looks like text."""
_PRINTABLE: Final = bytes([0x09, 0x0A, 0x0D, *range(0x20, 0x7F)])


def named_like_archive(path: str) -> bool:
    """Whether Gitleaks passes over ``path`` for its name; the directory does not
    count. Wider in one case: it reads a name in which ``.mz`` is not the end."""
    return _ARCHIVE_SUFFIX.search(path.rpartition("/")[2]) is not None


def is_archive(data: bytes) -> bool:
    """Whether ``data`` is an archive or compressed, told by its own marks: the
    start of the file, the header of a tar or a disk image, or the end record of
    a zip, which may have anything in front. Brotli and zlib have no such mark."""
    return bool(
        _ARCHIVE_START.match(data)
        or data.startswith(_TAR_MAGIC, 257)
        or data.startswith(b"CD001\x01", 32_769)
        or _starts_like_lzma(data)
        or _has_zip_end(data)
    )


def _starts_like_lzma(data: bytes) -> bool:
    """The header of an ``.lzma`` file, by the rule the xz tools use and with the
    first byte every common tool writes: the size of its dictionary is a power
    of two or one and a half of it, and its own size is unknown or below 256 GiB."""
    window = int.from_bytes(data[1:5], "little")
    size = int.from_bytes(data[5:13], "little")
    power = 1 << max(0, window.bit_length() - 1)
    return (
        len(data) >= 13
        and data[0] == 0x5D
        and ((window in (power, power + power // 2) and window >= 4_096) or window == 2**32 - 1)
        and (size == 2**64 - 1 or size < 2**38)
    )


def _has_zip_end(data: bytes) -> bool:
    """Whether the end record of a zip fits in the last bytes. Every mark there
    is looked at, since the comment of a zip can hold one that is no record."""
    first = max(0, len(data) - _ZIP_END_BYTES - _ZIP_COMMENT_BYTES)
    end = data.rfind(_ZIP_END, first)
    while end >= 0:
        comment = int.from_bytes(data[end + 20 : end + _ZIP_END_BYTES], "little")
        if end + _ZIP_END_BYTES + comment <= len(data):
            return True
        end = data.rfind(_ZIP_END, first, end)
    return False


def _is_text(data: bytes) -> bool:
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return b"\x00" not in data


def _worth_reading(archive: bytes) -> bool:
    """Whether an archive is read as text as well."""
    noise = len(archive.translate(None, _PRINTABLE))
    return len(archive) <= _SMALL_BYTES or noise * 10 < len(archive)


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
    """The files that count as read. An archive is not among them, also when a
    copy of it was handed over."""
    refused: tuple[FileEvidence, ...]
    copies: Mapping[str, Copy]


def _copy_name(path: str) -> str:
    """The path of the copy of ``path``: the same directory, a name made from a
    digest of the real path in letters of the private use area of Unicode, as many
    dots as the real name has, and its last ending, unless that is an archive's.

    An entry of a default branch's ``.gitleaksignore`` is a whole path and does
    not hold these letters. A pattern in the allowlist of its ``.gitleaks.toml``
    that asks for letters, digits or ``\\w`` does not fit them, and one that
    counts the dots, such as ``/[^/.]+\\.py$``, fits only when it fits the real
    name. What still fits is the ending or the directory, which are the real ones.
    """
    parent, slash, name = path.rpartition("/")
    stem, dot, ending = name.rpartition(".")
    if named_like_archive(f"{dot}{ending}"):
        ending = _PRIVATE
    digest = hashlib.sha256(path.encode("utf-8", "surrogateescape")).digest()
    letters = "".join(
        chr(ord(_PRIVATE) + int.from_bytes(digest[at : at + 2]) % 4_096) for at in range(0, 16, 2)
    )
    middle = f".{_PRIVATE}" * min(stem.count("."), _DOTS)
    return f"{parent}{slash}{letters}{middle}{dot}{ending}"


_PRIVATE: Final = "\ue000"
"""The first of the 4,096 letters a copy's name is made of."""
_DOTS: Final = 20


def hand_over(tree: Path, targets: Sequence[Target]) -> Handover:
    """Change the copies of ``targets`` in ``tree`` so that Gitleaks reads them.

    A path that its default allowlist hides is left alone: that gap is stated
    in the ledger. A real archive is refused as evidence and handed over all the
    same (``_worth_reading``). So is a file whose name ends in ``.br`` and that is
    not text: brotli leaves no mark that could tell it from other bytes.
    """
    kept: list[Target] = []
    refused: list[FileEvidence] = []
    copies: dict[str, Copy] = {}
    for target in targets:
        if gitleaks_allowlisted(target.path):
            kept.append(target)
            continue
        place = tree.joinpath(*target.path.split("/"))
        data = place.read_bytes()
        named = named_like_archive(target.path)
        archive = is_archive(data) or (
            target.path.lower().endswith(_NO_MARK) and not _is_text(data)
        )
        if not archive and not named and not _passed_over(data):
            kept.append(target)
            continue
        place.unlink()
        if archive:
            refused.append(FileEvidence(target.path, False, ARCHIVE))
            if not _worth_reading(data):
                continue
        shift = 1
        while _passed_over(b"\n" * shift + data[:_HEAD_BYTES]):
            shift += 1
        path = _copy_name(target.path) if named else target.path
        try:
            with tree.joinpath(*path.split("/")).open("xb") as copy:
                copy.write(b"\n" * shift)
                copy.write(data)
        except OSError:
            if not archive:
                refused.append(FileEvidence(target.path, False, NOT_HANDED_OVER))
            continue
        copies[path] = Copy(target.path, shift)
        if not archive:
            kept.append(target)
    return Handover(tuple(kept), tuple(refused), copies)
