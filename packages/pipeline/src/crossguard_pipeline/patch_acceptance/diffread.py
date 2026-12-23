"""``read_plain_diff``: the one form of unified diff this package accepts.

Besides the gate's ``patch_paths`` this is the only reader of a diff's text
here. It decides nothing by itself: it is stricter than ``git apply``, and
where a patch changed something is measured afterwards on what was applied
(``check_place``), never on what a hunk header says.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

_DIFF_GIT: Final = "diff --git "
_OLD: Final = "--- "
_NEW: Final = "+++ "
_NO_FILE: Final = "/dev/null"
_NO_NEWLINE: Final = "\\ No newline at end of file"
_INDEX: Final = re.compile(r"index [0-9a-f]{4,64}\.\.[0-9a-f]{4,64}( 100644)?")
_HUNK: Final = re.compile(
    r"@@ -([0-9]{1,9})(?:,([0-9]{1,9}))? \+([0-9]{1,9})(?:,([0-9]{1,9}))? @@(?: .*)?"
)


@dataclass(frozen=True)
class DiffFile:
    """One section of a plain diff: the two names as written and the counts of
    added and removed lines."""

    old: str
    new: str
    added: int
    removed: int

    @property
    def path(self) -> str | None:
        """The file the section names when it is written the usual way,
        ``--- a/P`` and ``+++ b/P`` with the same ``P``; else None."""
        if not self.old.startswith("a/") or not self.new.startswith("b/"):
            return None
        path = self.old[2:]
        return path if path and path == self.new[2:] else None


def _name(line: str, prefix: str) -> str | None:
    """The name on a ``---`` or ``+++`` line, taken as written. None for no
    name, ``/dev/null``, a quoted name and a name with a tab or a blank."""
    name = line[len(prefix) :]
    if not name or name == _NO_FILE or name.startswith('"'):
        return None
    return None if any(char.isspace() for char in name) else name


def _count(text: str | None) -> int:
    return 1 if text is None else int(text)


def read_plain_diff(diff: str) -> tuple[DiffFile, ...] | None:
    """The sections of ``diff`` when it has the one plain form, else None.

    A section is an optional ``diff --git X Y`` line, an optional ``index``
    line with no mode or the mode of a plain file (``100644``), ``--- X``,
    ``+++ Y`` and one or more hunks. A hunk is a header with the usual
    numbers and as many lines starting with a blank, ``+`` or ``-`` as the
    header counts, each of which the no-newline marker may follow. Lines are
    split at line feeds only, as ``patch_paths`` does. The names of the
    ``diff --git`` line must be the ones of the two file lines.

    Everything else is None: a new, deleted, renamed or copied file, an old
    or new mode, another mode on the ``index`` line (``git apply`` would set
    it on the file), a similarity line, a binary part, ``/dev/null``, a quoted
    name, a section without a hunk, a hunk shorter or longer than its header
    says, and any other line before, between or after sections.
    """
    lines = diff.split("\n")
    while lines and lines[-1] == "":
        lines.pop()
    sections: list[DiffFile] = []
    index = 0
    total = len(lines)
    while index < total:
        announced: list[str] | None = None
        if lines[index].startswith(_DIFF_GIT):
            announced = lines[index][len(_DIFF_GIT) :].split(" ")
            index += 1
            if index < total and _INDEX.fullmatch(lines[index]):
                index += 1
        if index + 1 >= total:
            return None
        if not lines[index].startswith(_OLD) or not lines[index + 1].startswith(_NEW):
            return None
        old = _name(lines[index], _OLD)
        new = _name(lines[index + 1], _NEW)
        if old is None or new is None:
            return None
        if announced is not None and announced != [old, new]:
            return None
        index += 2
        added = removed = hunks = 0
        while index < total:
            header = _HUNK.fullmatch(lines[index])
            if header is None:
                break
            index += 1
            hunks += 1
            old_left = _count(header.group(2))
            new_left = _count(header.group(4))
            while old_left > 0 or new_left > 0:
                if index >= total:
                    return None
                line = lines[index]
                index += 1
                if line.startswith(" "):
                    old_left -= 1
                    new_left -= 1
                elif line.startswith("-"):
                    old_left -= 1
                    removed += 1
                elif line.startswith("+"):
                    new_left -= 1
                    added += 1
                elif line != _NO_NEWLINE:
                    return None
                if old_left < 0 or new_left < 0:
                    return None
            if index < total and lines[index] == _NO_NEWLINE:
                index += 1
        if hunks == 0:
            return None
        sections.append(DiffFile(old=old, new=new, added=added, removed=removed))
    return tuple(sections) or None
