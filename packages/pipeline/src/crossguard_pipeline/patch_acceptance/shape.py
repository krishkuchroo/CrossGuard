"""``check_shape``: D-13 on the text of a diff, before anything is applied."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from crossguard_contracts import Finding, Manifest, SurfaceClass, match_any

from ..gating.patches import patch_paths
from ..scanning.fs import validate_repo_path
from .diffread import read_plain_diff
from .outcome import Outcome, PatchDetail
from .tables import MAX_PATCH_BYTES, is_dependency_file, is_startup_file

_PASSED = Outcome(True)


def _refused(detail: PatchDetail) -> Outcome:
    return Outcome(False, detail.value)


def _holds(test: Callable[[], bool]) -> bool:
    """``test()``; true when it raises. A pattern that cannot be matched
    against the path refuses."""
    try:
        return test()
    except Exception:
        return True


def check_shape(
    diff: str, finding: Finding, *, manifest: Manifest | None, head_dir: Path | None
) -> Outcome:
    """Whether ``diff`` is a small plain change of the target finding's own
    production file. It reads the text only and can only refuse.

    In this order: the diff in UTF-8 is at most ``MAX_PATCH_BYTES``
    (``too-large``); the gate's ``patch_paths`` can tell its paths
    (``paths-not-readable``); it has the one plain form of ``read_plain_diff``
    (``not-plain-diff``); the finding has a file and lines (``no-location``);
    it has one section, written ``--- a/F`` and ``+++ b/F`` for the finding's
    file ``F``, and ``patch_paths`` names exactly ``a/F``, ``b/F`` and ``F``
    (``other-file``); ``F`` matches no ``secret_paths`` (``secret-path``), is
    not protected (``protected-path``), is on the production surface
    (``not-production-surface``), is no dependency file (``dependency-file``)
    and no start-up file (``startup-file``); added plus removed lines are at
    most ``gate.limits.max_patch_changed_lines`` (``too-many-lines``).

    Without a manifest the contract's defaults apply: the default protected
    files, every path production, the default limit.

    Anchors: the finding's file is written by the stage that made the finding
    (the scan stage, the manifest checks or the corroboration stage), never by
    the model that wrote the diff. ``manifest`` is the default branch's, which
    a pull request cannot write. The tables are constants of this package, and
    ``patch_paths`` is the gate's own reader, so this check and the gate read
    the same names. The diff is the thing judged and anchors nothing.
    """
    try:
        size = len(diff.encode("utf-8"))
    except UnicodeError:
        return _refused(PatchDetail.NOT_PLAIN_DIFF)
    if size > MAX_PATCH_BYTES:
        return _refused(PatchDetail.TOO_LARGE)
    named = patch_paths(diff)
    if named is None:
        return _refused(PatchDetail.PATHS_NOT_READABLE)
    sections = read_plain_diff(diff)
    if sections is None:
        return _refused(PatchDetail.NOT_PLAIN_DIFF)
    path = finding.file
    if path is None or finding.lines is None or not validate_repo_path(path):
        return _refused(PatchDetail.NO_LOCATION)
    if any(section.path != path for section in sections):
        return _refused(PatchDetail.OTHER_FILE)
    if named != frozenset({f"a/{path}", f"b/{path}", path}):
        return _refused(PatchDetail.OTHER_FILE)
    if len(sections) != 1:
        return _refused(PatchDetail.NOT_PLAIN_DIFF)
    rules = manifest if manifest is not None else Manifest()
    if _holds(lambda: match_any(rules.secret_paths, path)):
        return _refused(PatchDetail.SECRET_PATH)
    if _holds(lambda: rules.is_protected(path)):
        return _refused(PatchDetail.PROTECTED_PATH)
    if _holds(lambda: rules.surface_for(path) is not SurfaceClass.PRODUCTION):
        return _refused(PatchDetail.NOT_PRODUCTION_SURFACE)
    if is_dependency_file(path):
        return _refused(PatchDetail.DEPENDENCY_FILE)
    if is_startup_file(path, head_dir):
        return _refused(PatchDetail.STARTUP_FILE)
    changed = sum(section.added + section.removed for section in sections)
    if changed > rules.gate.limits.max_patch_changed_lines:
        return _refused(PatchDetail.TOO_MANY_LINES)
    return _PASSED
