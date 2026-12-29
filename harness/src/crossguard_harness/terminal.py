"""Text for a person at a terminal, with names in it that somebody else may have chosen.

A file name may hold a line break, an escape sequence or a mark that turns the direction of the
text. ``say`` prints every line of ``init``, ``run`` and ``exec``, so none of these can add a line
of its own or drive the terminal, whichever part of the harness put the name there.
"""

from __future__ import annotations

import shlex
from collections.abc import Sequence
from typing import TextIO

MAX_LINE = 4000
MAX_NAME = 100
_CUT = "..."


def visible(text: str) -> str:
    """``text`` with ``\\xNN``, ``\\uNNNN`` or ``\\UNNNNNNNN`` for what is not printable."""
    out: list[str] = []
    for char in text:
        code = ord(char)
        if char.isprintable():
            out.append(char)
        elif code <= 0xFF:
            out.append(f"\\x{code:02x}")
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    return "".join(out)


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - len(_CUT)] + _CUT


def brief(name: str, limit: int = MAX_NAME) -> str:
    """A name inside a line: cut to ``limit``, and in quotes when its end would not be clear."""
    return shlex.quote(_cut(name, limit))


def listing(names: Sequence[str], shown: int, limit: int = MAX_NAME) -> str:
    """The first ``shown`` names and how many there are besides."""
    text = ", ".join(brief(name, limit) for name in names[:shown])
    return f"{text} and {len(names) - shown} more" if len(names) > shown else text


def say(line: str, stream: TextIO) -> None:
    """Print one line, whatever is in it."""
    print(_cut(visible(line), MAX_LINE), file=stream)
