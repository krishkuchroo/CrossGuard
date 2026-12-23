"""``apply_patch``: a proposal applied with ``git apply`` in a private
workspace of this lane (D-15, D-21).

The workspace is built as the scan stage builds the head workspace: files are
copied out of the head checkout through the ``O_NOFOLLOW`` walk of
``scanning.fs`` into a fresh temporary directory. The head checkout is only
read. Nothing of ``git``'s output is read or kept.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from crossguard_contracts import Finding, SizeLimits

from ..conformance.pytree import PythonTree
from ..scanning.fs import (
    RunDirs,
    copy_targets,
    digest_regular,
    make_run_dirs,
    remove_run_dirs,
    validate_repo_path,
)
from ..scanning.model import Scanner, Side, Target
from ..scanning.runner import tool_env
from ..scanning.targets import classify_changed, targets_for
from ..types import ReviewContext
from .outcome import Outcome, PatchDetail

GIT_APPLY_ARGV: Final = ("git", "apply", "--whitespace=nowarn", "-")
"""The whole command line. It is the one of the patch sandbox's runner, so the
two appliers differ in nothing this lane chose. No option that changes names
(``-p``, ``--directory``) and none that widens what may be written
(``--unsafe-paths``, ``--3way``, ``--reject``, ``--index``) may be added: the
gate's ``patch_paths`` reads a diff as ``git apply`` at the root reads it."""
GIT_APPLY_TIMEOUT_S: Final = 30.0
WORKSPACE_PREFIX: Final = "crossguard-patched-"
_GIT_DIR: Final = ".git"


@dataclass(frozen=True)
class GitRun:
    """What one ``git`` process did. ``exit_code`` is None when it never finished."""

    exit_code: int | None
    timed_out: bool = False
    not_found: bool = False


GitStarter = Callable[[Sequence[str], Path, Mapping[str, str], bytes, float], GitRun]


def start_git(
    argv: Sequence[str], cwd: Path, env: Mapping[str, str], data: bytes, timeout_s: float
) -> GitRun:
    """Run ``argv`` in ``cwd`` with ``data`` on standard input.

    Standard output and standard error are discarded. The process runs in a
    session of its own, and after ``timeout_s`` its whole group is killed."""
    try:
        process = subprocess.Popen(
            list(argv),
            cwd=cwd,
            env=dict(env),
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        return GitRun(exit_code=None, not_found=True)
    try:
        process.communicate(data, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        with contextlib.suppress(Exception):
            process.communicate()
        return GitRun(exit_code=None, timed_out=True)
    return GitRun(exit_code=process.returncode)


def git_env(dirs: RunDirs) -> dict[str, str]:
    """The whole environment of ``git apply``, built from nothing: ``PATH``, a
    ``HOME`` and ``TMPDIR`` inside the workspace, the system and global
    configuration and attributes switched off, no terminal prompt, a ceiling
    at the workspace root so that no repository above it is found, and the C
    locale. No variable of this process but ``PATH`` reaches ``git``."""
    return tool_env(
        dirs.home,
        dirs.tmp,
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CEILING_DIRECTORIES": str(dirs.root),
            "LC_ALL": "C",
        },
    )


@dataclass(frozen=True)
class PatchedTree:
    """A private workspace that holds files of the head checkout with one
    proposal applied. Only this process writes it.

    ``root`` is the tree a scanner or a checker reads. ``files`` are the
    repository-relative paths copied into it, and ``digests`` what each held
    before the patch was applied: the SHA-256 of its bytes and whether an
    executable bit was set. The caller calls ``close`` in a ``finally``."""

    root: Path
    files: frozenset[str]
    dirs: RunDirs
    digests: Mapping[str, tuple[str, bool]]

    def close(self) -> None:
        """Remove the workspace. Calling it again does nothing."""
        remove_run_dirs(self.dirs)


def _max_file_bytes(ctx: ReviewContext) -> int:
    if ctx.manifest is not None:
        return ctx.manifest.gate.limits.max_file_bytes
    return SizeLimits().max_file_bytes


def _head_paths(ctx: ReviewContext, head_dir: Path) -> list[str]:
    """What the workspace holds: the head scan's targets (every changed
    regular file) and every ``.py`` file of the head tree, so that the route
    check and the checkers that resolve names see a whole tree. Nothing under
    a ``.git`` directory."""
    limit = _max_file_bytes(ctx)
    changed = targets_for(
        Scanner.GITLEAKS, classify_changed(ctx), side=Side.HEAD, max_file_bytes=limit
    )
    paths = {target.path for target in changed}
    paths.update(PythonTree.load(head_dir, max_bytes=limit).files)
    return sorted(
        path
        for path in paths
        if validate_repo_path(path)
        and _GIT_DIR not in (segment.casefold() for segment in path.split("/"))
    )


def _build(ctx: ReviewContext, head_dir: Path, dirs: RunDirs) -> PatchedTree:
    targets = [Target(path, path) for path in _head_paths(ctx, head_dir)]
    copied, _ = copy_targets(head_dir, targets, dirs.tree, max_bytes=None)
    digests = {target.path: digest_regular(dirs.tree, target.path) for target in copied}
    return PatchedTree(root=dirs.tree, files=frozenset(digests), dirs=dirs, digests=dict(digests))


def apply_patch(
    ctx: ReviewContext,
    diff: str,
    finding: Finding,
    *,
    start: GitStarter = start_git,
) -> tuple[Outcome, PatchedTree | None]:
    """Apply ``diff`` to a copy of the head tree; the tree when it applied.

    No head checkout is ``no-head-checkout``. The workspace is made with
    ``make_run_dirs``; the target finding's file not copied into it (missing,
    a symbolic link, not a regular file) is ``file-not-copied``. Then
    ``GIT_APPLY_ARGV`` runs with the workspace's tree as working directory,
    the diff's UTF-8 bytes on standard input and the environment of
    ``git_env``. ``git`` not started is ``git-not-available``, the time limit
    ``apply-timeout``, any exit status but 0 ``does-not-apply``. On every
    refusal, and when anything raises, the workspace is removed before this
    function returns. It never raises for a diff or a tree.

    ``start`` is the function that starts the process; a test stands in for it.

    A patch that does not apply is refused and never repaired. What the
    applied patch changed, and where, is ``check_place``'s to measure.
    """
    head_dir = ctx.head_dir
    if head_dir is None:
        return Outcome(False, PatchDetail.NO_HEAD_CHECKOUT.value), None
    dirs: RunDirs | None = None
    detail = PatchDetail.FILE_NOT_COPIED
    try:
        dirs = make_run_dirs(WORKSPACE_PREFIX)
        tree = _build(ctx, head_dir, dirs)
        if finding.file is not None and finding.file in tree.files:
            detail = PatchDetail.DOES_NOT_APPLY
            data = diff.encode("utf-8")
            detail = PatchDetail.GIT_NOT_AVAILABLE
            run = start(GIT_APPLY_ARGV, dirs.tree, git_env(dirs), data, GIT_APPLY_TIMEOUT_S)
            if run.timed_out:
                detail = PatchDetail.APPLY_TIMEOUT
            elif not run.not_found and run.exit_code != 0:
                detail = PatchDetail.DOES_NOT_APPLY
            elif not run.not_found:
                dirs = None
                return Outcome(True), tree
    except Exception:
        return Outcome(False, detail.value), None
    finally:
        if dirs is not None:
            remove_run_dirs(dirs)
    return Outcome(False, detail.value), None
