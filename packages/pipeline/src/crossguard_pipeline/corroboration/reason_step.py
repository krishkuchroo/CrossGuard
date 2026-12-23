"""The reason step of the corroborate stage (C2, D-14): for each dismissal,
the one checker its reason code names, at the scanner finding's own sink.

The step calls no model and reads no verdict. ``corroboration.run`` hands it,
for each dismissal, the scanner finding the run holds and the reason code,
and nothing else: no cited place, no quote and no rationale reach this
module. The checkers are ``reasons.check_reason``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

from crossguard_contracts import Check, Manifest, ReasonCode

from ..conformance.anchors import reference_root
from ..conformance.pytree import PythonTree
from ..reasons import Trees, check_reason
from ..types import ReviewContext
from .head import HeadFiles
from .run import ReasonAsk

_READS_TREES: Final = frozenset(
    {ReasonCode.SAFE_API_VARIANT, ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION}
)
"""The reasons whose checker reads more than the finding's own file."""


def _tree(root: Path | None, max_bytes: int) -> PythonTree | None:
    """The tree of one checkout, or ``None`` when there is none or it cannot
    be loaded. A missing tree can only keep a reason from being confirmed."""
    if root is None:
        return None
    try:
        return PythonTree.load(root, max_bytes=max_bytes)
    except Exception:
        return None


class _RunTrees:
    """The trees of one stage call, built when the first checker needs them
    and at most once."""

    def __init__(self, ctx: ReviewContext) -> None:
        self._ctx = ctx
        self._built: Trees | None = None

    def get(self) -> Trees:
        if self._built is None:
            ctx = self._ctx
            manifest = ctx.manifest
            max_bytes = (manifest or Manifest()).gate.limits.max_file_bytes
            sanitizers: tuple[str, ...] = ()
            if manifest is not None:
                sanitizers = tuple(manifest.effective_trust_anchors().trusted_sanitizers)
            self._built = Trees(
                head=_tree(ctx.head_dir, max_bytes),
                reference=_tree(reference_root(ctx), max_bytes),
                sanitizers=sanitizers,
            )
        return self._built


def reason_step(
    ctx: ReviewContext, head: HeadFiles, asks: Sequence[ReasonAsk]
) -> Mapping[int, Check]:
    """One ``c2`` check for each ask whose reason has a checker.

    For each ask the checker of its reason code is run on the head bytes of
    the finding's own file, read through ``head``; a file that cannot be read
    is handed on as no source, which the checker answers with
    ``file-not-parsed``. The reason ``other`` has no checker: its index is
    left out, which the stage and the gate read as "not run". Every other
    answer goes in as the outcome's own check, passed or not passed with one
    word of ``ReasonDetail``.

    The head tree, the reference tree and the sanitizer names are built once
    in a call, and only when an ask names ``safe_api_variant`` or
    ``sanitized_by_trusted_function``, the two checkers that read them. A tree
    that cannot be loaded is ``None``.

    The step is given the scanner finding and which checker to run, and
    nothing else of the verdict. Anchors: the finding is the one triage
    holds, written by the scan; the head bytes are read by code from the
    checkout, without following a symlink and within the default branch
    manifest's size cap; the sanitizer names come from the default branch's
    manifest and the reference tree is the default branch's checkout (the
    merge base's without one), neither of which the pull request can write.
    The pull request writes the head bytes: a checker shows a property of
    what is there, and can only fail to confirm.
    """
    trees = _RunTrees(ctx)
    checks: dict[int, Check] = {}
    for ask in asks:
        file = ask.finding.file
        source = None if file is None else head.data(file)
        needed = trees.get() if ask.reason in _READS_TREES else None
        outcome = check_reason(ask.reason, ask.finding, source, trees=needed)
        if outcome is not None:
            checks[ask.index] = outcome.check()
    return checks
