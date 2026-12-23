"""``check_place`` and ``map_lines``: what an applied patch changed, and where
the finding's lines went (D-13 on the effect, and the mapping of D-16).

Both are measured on what ``git apply`` did, by comparing the head file with
the patched file. ``git apply`` places a hunk by its context and may move it,
so the line numbers a model wrote in a hunk header prove nothing.
"""

from __future__ import annotations

import difflib
import os
from collections import Counter
from pathlib import Path

from crossguard_contracts import Finding, Manifest

from ..analysis.linediff import DEFAULT_MAX_LINES, DEFAULT_MAX_PAIRS, line_changes
from ..analysis.pysource import is_python_file, split_lines
from ..scanning.fs import digest_regular, read_regular
from ..types import ReviewContext
from .outcome import Outcome, PatchDetail
from .tree import PatchedTree

_PASSED = Outcome(True)


def _refused(detail: PatchDetail) -> Outcome:
    return Outcome(False, detail.value)


def _workspace_files(root: Path) -> set[str] | None:
    """Every path under ``root`` that is not a directory; None when one of
    them is not a regular file, or a directory is a symbolic link."""
    found: set[str] = set()
    base = os.fspath(root)
    for current, dirnames, filenames in os.walk(base, followlinks=False):
        for name in dirnames:
            if os.path.islink(os.path.join(current, name)):
                return None
        for name in filenames:
            full = os.path.join(current, name)
            if os.path.islink(full) or not os.path.isfile(full):
                return None
            found.add(os.path.relpath(full, base).replace(os.sep, "/"))
    return found


def _only_target_changed(tree: PatchedTree, target: str) -> bool:
    """Whether the workspace holds exactly the files that were copied into it,
    each but ``target`` with the bytes and the executable bit it was copied
    with, and ``target`` with the executable bit it was copied with."""
    present = _workspace_files(tree.root)
    if present is None or present != set(tree.files):
        return False
    for path in sorted(tree.files):
        before = tree.digests.get(path)
        if before is None:
            return False
        digest, executable = digest_regular(tree.root, path)
        if executable != before[1] or (path != target and digest != before[0]):
            return False
    return True


def check_place(ctx: ReviewContext, tree: PatchedTree, finding: Finding) -> Outcome:
    """Whether the applied patch changed the target finding's file, only that
    file, and only near the finding's own lines. It can only refuse.

    Any path of the workspace that was added, removed, is no regular file, or
    has other bytes or another executable bit than it was copied with, besides
    the bytes of the finding's file, is ``changed-other-file``. The finding's
    file unchanged is ``nothing-changed``. Then the head file and the patched
    file are compared line by line (``line_changes``, bounded as there): a
    comparison it will not make, a finding without lines and a head file that
    is not the one copied are ``not-comparable``. Every head line the patch
    removed or replaced, and every place where it inserted lines (counted as
    the head line that follows the insertion), must lie between the finding's
    first line minus ``gate.limits.patch_window_lines`` and its last line plus
    that window, else ``outside-window``.

    Anchors: the finding's file and lines are written by the stage that made
    the finding. The window is the default-branch manifest's, or the
    contract's default without one. The head file's bytes are read by code
    from the head checkout, and the patched bytes are what ``git apply`` left
    in a workspace only this process writes; what each file of that workspace
    held before is recorded by ``apply_patch``. The diff's own line numbers
    are never read.
    """
    try:
        return _check_place(ctx, tree, finding)
    except Exception:
        return _refused(PatchDetail.NOT_COMPARABLE)


def _check_place(ctx: ReviewContext, tree: PatchedTree, finding: Finding) -> Outcome:
    path = finding.file
    if path is None or path not in tree.files or not _only_target_changed(tree, path):
        return _refused(PatchDetail.CHANGED_OTHER_FILE)
    patched = read_regular(tree.root, path)
    digest, _ = digest_regular(tree.root, path)
    if digest == tree.digests[path][0]:
        return _refused(PatchDetail.NOTHING_CHANGED)
    if ctx.head_dir is None or finding.lines is None:
        return _refused(PatchDetail.NOT_COMPARABLE)
    head = read_regular(ctx.head_dir, path)
    if digest_regular(ctx.head_dir, path)[0] != tree.digests[path][0]:
        return _refused(PatchDetail.NOT_COMPARABLE)
    changes = line_changes(patched, head, python=is_python_file(path, head[:256]))
    if changes.whole_file:
        return _refused(PatchDetail.NOT_COMPARABLE)
    rules = ctx.manifest if ctx.manifest is not None else Manifest()
    window = rules.gate.limits.patch_window_lines
    first = finding.lines.start - window
    last = finding.lines.end + window
    if any(not first <= line <= last for line in changes.changed | changes.deletions):
        return _refused(PatchDetail.OUTSIDE_WINDOW)
    return _PASSED


def _common_prefix(a: list[bytes], b: list[bytes]) -> int:
    count = 0
    for x, y in zip(a, b, strict=False):
        if x != y:
            break
        count += 1
    return count


def map_lines(head: bytes, patched: bytes, lines: tuple[int, int]) -> tuple[int, int] | None:
    """Where the head lines ``lines`` (first and last, 1-based, inclusive) are
    in the patched file: the smallest range that holds the counterpart of each
    of them. A line the patch kept maps to itself where it now stands; a line
    it replaced maps to the whole replacement; a line it deleted with nothing
    in its place maps to nothing. None when nothing is left, when ``lines``
    are not lines of the head file, and when the files are too large to
    compare (the bounds of ``analysis.linediff``).

    Both files are split as Python sources are (``split_lines``). The
    comparison is ``difflib.SequenceMatcher`` over the two files' lines after
    the common first and last lines are cut off.
    """
    first, last = lines
    a = split_lines(head, python=True)
    b = split_lines(patched, python=True)
    if not 1 <= first <= last <= len(a):
        return None
    if len(a) > DEFAULT_MAX_LINES or len(b) > DEFAULT_MAX_LINES:
        return None
    prefix = _common_prefix(a, b)
    limit = min(len(a), len(b)) - prefix
    suffix = min(_common_prefix(a[::-1], b[::-1]), limit)
    a_mid = a[prefix : len(a) - suffix]
    b_mid = b[prefix : len(b) - suffix]
    counts = Counter(b_mid)
    if sum(n * counts.get(line, 0) for line, n in Counter(a_mid).items()) > DEFAULT_MAX_PAIRS:
        return None
    wanted = range(first - 1, last)
    found: list[int] = []
    shift = len(b) - len(a)
    found.extend(index for index in wanted if index < prefix)
    found.extend(index + shift for index in wanted if index >= len(a) - suffix)
    matcher = difflib.SequenceMatcher(None, a_mid, b_mid, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        inside = [i for i in range(i1, i2) if prefix + i in wanted]
        if not inside:
            continue
        if tag == "equal":
            found.extend(prefix + j1 + (i - i1) for i in inside)
        elif tag == "replace":
            found.extend(range(prefix + j1, prefix + j2))
    if not found:
        return None
    return min(found) + 1, max(found) + 1
