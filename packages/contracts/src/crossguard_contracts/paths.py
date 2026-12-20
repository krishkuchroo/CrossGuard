"""Path matching for every manifest path list (spec 5.1).

One function, ``match_path``, is used for ``surfaces``, ``sensitive_paths``,
``secret_paths``, ``human_approval_paths`` and ``protected_files``, by the
pipeline and the harness alike, so the two can never disagree about a path.

Glob semantics
--------------
* Patterns and paths are repository-relative POSIX paths: ``/`` separates
  segments, and there is no leading ``/`` or ``./``.
* Matching is case-sensitive and anchored at the repository root at both ends.
  A pattern without ``/`` therefore names a file at the root only: ``CODEOWNERS``
  does not match ``docs/CODEOWNERS``. Write ``**/CODEOWNERS`` for any depth.
* ``*`` matches any run of characters inside one segment, including none.
  ``?`` matches exactly one character inside one segment. Neither matches ``/``.
* ``**`` as a whole segment matches any number of whole segments. In the middle
  or at the start that number may be zero (``**/CLAUDE.md`` matches ``CLAUDE.md``
  and ``a/b/CLAUDE.md``); as the last segment it is at least one, so ``a/**``
  matches everything under ``a`` at any depth but not a file named ``a``.
* ``**`` inside a segment next to other characters is read as ``*``.
* Every other character matches itself. There are no character classes, no
  brace expansion and no negation.

A path that is absolute, empty, or has an empty, ``.`` or ``..`` segment is
refused with ``ValueError`` rather than answered: callers normalise first, and a
path that cannot be normalised must fail loudly, not fall through as "unmatched".
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import lru_cache
from typing import Annotated

from pydantic import AfterValidator


def _check_relative(value: str, what: str) -> None:
    if not value or value.startswith("/") or "\\" in value or "\0" in value:
        raise ValueError(f"{what} must be a repository-relative POSIX path: {value!r}")
    if any(segment in ("", ".", "..") for segment in value.split("/")):
        raise ValueError(f"{what} must not hold empty, '.' or '..' segments: {value!r}")


def _segment_regex(segment: str) -> str:
    out: list[str] = []
    for char in segment:
        if char == "*":
            if not out or out[-1] != "[^/]*":
                out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(char))
    return "".join(out)


@lru_cache(maxsize=4096)
def _compile(pattern: str) -> re.Pattern[str]:
    _check_relative(pattern, "pattern")
    segments = pattern.split("/")
    last = len(segments) - 1
    parts: list[str] = []
    for index, segment in enumerate(segments):
        if segment == "**":
            parts.append(".+" if index == last else "(?:[^/]+/)*")
        else:
            parts.append(_segment_regex(segment) + ("" if index == last else "/"))
    return re.compile("".join(parts), flags=re.DOTALL)


def validate_pattern(pattern: str) -> str:
    """Return ``pattern`` if it is a usable glob; raise ``ValueError`` otherwise."""
    _compile(pattern)
    return pattern


PathGlob = Annotated[str, AfterValidator(validate_pattern)]
"""A glob that ``match_path`` accepts; a manifest holding any other is invalid."""


def match_path(pattern: str, path: str) -> bool:
    """Whether the repository-relative ``path`` matches the glob ``pattern``.

    See the module docstring for the semantics. Raises ``ValueError`` when
    either argument is not a normalised repository-relative path.
    """
    _check_relative(path, "path")
    return _compile(pattern).fullmatch(path) is not None


def match_any(patterns: Iterable[str], path: str) -> bool:
    """Whether ``path`` matches at least one of ``patterns``."""
    return any(match_path(pattern, path) for pattern in patterns)
