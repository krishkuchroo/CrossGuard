"""The Claude Code executable: version parsing and the minimum version this launcher needs."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .base import HarnessError

# One constant for the floor, set by the newest settings key the generated file uses:
#   sandbox.network.strictAllowlist                      2.1.219
#   permissions.blockReadsOutsideWorkingDirectories      2.1.257
#   --permission-prompts                                 2.1.259
#   permissions.blockWritesOutsideWorkingDirectories     2.1.314
MIN_CLAUDE_VERSION: tuple[int, int, int] = (2, 1, 314)

_VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)")


@dataclass(frozen=True)
class ClaudeBinary:
    path: str
    version: tuple[int, int, int]

    @property
    def version_text(self) -> str:
        return ".".join(str(part) for part in self.version)


def parse_claude_version(text: str) -> tuple[int, int, int]:
    """Parse ``2.1.353 (Claude Code)`` style output into a tuple."""
    lines = text.strip().splitlines()
    first = lines[0].strip() if lines else ""
    found = _VERSION.match(first)
    if found is None:
        raise HarnessError(f"cannot read a claude version from {first!r}")
    return (int(found.group(1)), int(found.group(2)), int(found.group(3)))
