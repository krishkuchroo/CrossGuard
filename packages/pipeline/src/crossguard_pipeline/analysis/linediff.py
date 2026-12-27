"""Which head lines a pull request added or changed, computed from the two file
versions with ``difflib`` (spec 5.2 step 2), not taken from the pull request.

``difflib`` is quadratic in the number of equal line pairs, so a hostile file
of repeated lines could spend the stage's time budget in the diff. The common
prefix and suffix are cut off first; then a file with more than ``max_lines``
lines on either side, or whose remaining middle has more than ``max_pairs``
pairs of equal lines, counts as changed throughout.
"""

from __future__ import annotations

import difflib
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass

from .pysource import split_lines

DEFAULT_MAX_LINES = 20_000
DEFAULT_MAX_PAIRS = 5_000_000


@dataclass(frozen=True)
class RemovedRun:
    """Neighbouring merge-base lines that the head does not have at this place."""

    first: int
    last: int
    """The first and last of them, 1-based lines of the merge base."""
    at: int
    """The head line they stood before; one past the last line for the end;
    zero when the two versions were not compared line by line."""


@dataclass(frozen=True)
class LineChanges:
    """Changed head lines (1-based).

    ``changed`` holds head lines added or replaced. ``deletions`` holds, for
    each place where merge-base lines vanished, the head line at that place.
    ``whole_file`` means every line counts as changed (an added file, or a
    file over the line guard).
    ``removed`` holds the merge-base lines behind ``deletions``, in order. With
    ``whole_file`` it holds the lines of the merge base that the head has fewer
    of, with no place; it is empty when there is no merge-base version.
    """

    changed: frozenset[int]
    deletions: frozenset[int]
    whole_file: bool = False
    removed: tuple[RemovedRun, ...] = ()

    # The ``touches_*`` methods count deletion points as well as changed lines:
    # removing a line from a scope touches that scope.

    def touches_line(self, n: int) -> bool:
        return self.whole_file or n in self.changed or n in self.deletions

    def touches_range(self, start: int, end: int) -> bool:
        if self.whole_file:
            return True
        return any(start <= n <= end for n in self.changed | self.deletions)

    def touches_any(self, pred: Callable[[int], bool]) -> bool:
        if self.whole_file:
            return True
        return any(pred(n) for n in self.changed | self.deletions)


def _common_prefix(a: list[bytes], b: list[bytes]) -> int:
    n = 0
    for x, y in zip(a, b, strict=False):
        if x != y:
            break
        n += 1
    return n


def _equal_pairs(a: list[bytes], b: list[bytes]) -> int:
    counts = Counter(b)
    return sum(n * counts.get(line, 0) for line, n in Counter(a).items())


def _not_compared(base: list[bytes], head: list[bytes]) -> LineChanges:
    """The answer for two versions over a guard. Which lines are gone is still
    told, by counting equal lines, so that no size of a file hides a removal."""
    left = Counter(head)
    runs: list[RemovedRun] = []
    for number, line in enumerate(base, start=1):
        if left[line] > 0:
            left[line] -= 1
        elif runs and runs[-1].last == number - 1:
            runs[-1] = RemovedRun(runs[-1].first, number, 0)
        else:
            runs.append(RemovedRun(number, number, 0))
    return LineChanges(frozenset(), frozenset(), whole_file=True, removed=tuple(runs))


def line_changes(
    base: bytes | None,
    head: bytes,
    *,
    python: bool,
    max_lines: int = DEFAULT_MAX_LINES,
    max_pairs: int = DEFAULT_MAX_PAIRS,
) -> LineChanges:
    """The head lines that differ from ``base``; ``base`` None is an added file."""
    if base is None:
        return LineChanges(frozenset(), frozenset(), whole_file=True)
    base_lines = split_lines(base, python=python)
    head_lines = split_lines(head, python=python)
    if len(base_lines) > max_lines or len(head_lines) > max_lines:
        return _not_compared(base_lines, head_lines)
    prefix = _common_prefix(base_lines, head_lines)
    limit = min(len(base_lines), len(head_lines)) - prefix
    suffix = min(_common_prefix(base_lines[::-1], head_lines[::-1]), limit)
    base_mid = base_lines[prefix : len(base_lines) - suffix]
    head_mid = head_lines[prefix : len(head_lines) - suffix]
    if _equal_pairs(base_mid, head_mid) > max_pairs:
        return _not_compared(base_lines, head_lines)
    changed: set[int] = set()
    deletions: set[int] = set()
    removed: list[RemovedRun] = []
    matcher = difflib.SequenceMatcher(None, base_mid, head_mid, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag in ("replace", "insert"):
            changed.update(range(prefix + j1 + 1, prefix + j2 + 1))
        if tag in ("replace", "delete"):
            deletions.add(max(1, min(prefix + j1 + 1, len(head_lines))))
            removed.append(RemovedRun(prefix + i1 + 1, prefix + i2, prefix + j1 + 1))
    return LineChanges(frozenset(changed), frozenset(deletions), removed=tuple(removed))
