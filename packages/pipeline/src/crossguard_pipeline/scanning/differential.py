"""New versus pre-existing (spec 5.2 step 2).

A head result is new when the head has more results with its fingerprint than
the merge base; among equal-fingerprint head results the extra ones are taken
first from results on changed lines, then by highest start line. A result
that is not extra by count is still new when the diff touches its scope.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Sequence

from crossguard_contracts import Novelty

from .model import RawResult


def _never(result: RawResult) -> bool:
    del result
    return False


def mark_novelty(
    head: Sequence[RawResult],
    base: Sequence[RawResult] | None,
    *,
    on_changed_line: Callable[[RawResult], bool] = _never,
    scope_touched: Callable[[RawResult], bool] = _never,
) -> list[Novelty]:
    """One ``Novelty`` per head result, in the order given.

    ``base`` None means the merge-base side was not scanned: every head result is new.
    """
    if base is None:
        return [Novelty.NEW] * len(head)
    base_counts = Counter(r.fingerprint for r in base)
    by_fp: dict[str, list[int]] = {}
    for index, result in enumerate(head):
        by_fp.setdefault(result.fingerprint, []).append(index)
    new: set[int] = set()
    for fp, indices in by_fp.items():
        extra = len(indices) - base_counts.get(fp, 0)
        if extra <= 0:
            continue

        def rank(i: int) -> tuple[bool, int]:
            lines = head[i].lines
            return (on_changed_line(head[i]), lines[0] if lines is not None else 0)

        new.update(sorted(indices, key=rank, reverse=True)[:extra])
    return [
        Novelty.NEW if i in new or scope_touched(r) else Novelty.PRE_EXISTING
        for i, r in enumerate(head)
    ]
