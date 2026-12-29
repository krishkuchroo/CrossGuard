"""Characters a person who reads a patch does not see, or sees as an empty place.

``patch_requests.edits`` refuses them in a new line and ``summary`` shows their
number in their place. Both ask this function, so nothing is let through that
is not shown.
"""

from __future__ import annotations

import unicodedata
from typing import Final

_IGNORABLE: Final = (
    *((0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5)),
    *((0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164)),
    *((0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8)),
    *((0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF)),
)
"""The Unicode property ``Default_Ignorable_Code_Point``, whole: what a program
shows nothing for. Python's ``unicodedata`` does not have it."""

_EMPTY_BY_NAME: Final = frozenset({"BLANK", "FILLER", "NULL"})
"""A character with one of these words in its Unicode name is an empty glyph in
a script or a notation. A few of them are seen, and are taken along."""


def is_unseen(char: str) -> bool:
    """Whether ``char`` is not seen as what it is.

    By rule: every control and format character, surrogate, private and
    unassigned one (the categories ``C``); every separator but the plain blank
    (``Z``); what is ignorable by default; and an empty glyph by its name. A
    tab is a control character: a caller that wants tabs asks before.
    """
    if " " <= char <= "~":
        return False
    if unicodedata.category(char)[0] in "CZ":
        return True
    code = ord(char)
    if any(first <= code <= last for first, last in _IGNORABLE):
        return True
    words = unicodedata.name(char, "").replace("-", " ").split()
    return not _EMPTY_BY_NAME.isdisjoint(words)


def code_point(char: str) -> str:
    """``char`` as its number, ``{U+202E}``. The braces mean nothing in Markdown."""
    return f"{{U+{ord(char):04X}}}"
