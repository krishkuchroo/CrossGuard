"""Read the manifest from the repository's default branch, never from the working tree.

The anchor is the commit that ``refs/remotes/origin/HEAD`` names (or ``--manifest-ref``).
A pull request or a checked-out branch changes the working tree, not that ref, so the
manifest that decides what the session may do cannot be edited from inside the session.
Only git plumbing runs, with no shell and a minimal environment, because the launcher
runs git outside any sandbox against a repository it does not trust.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass

from crossguard_contracts import Manifest

from .base import HarnessError

MANIFEST_FILENAME = "security-arch.yaml"
DEFAULT_MANIFEST_REF = "refs/remotes/origin/HEAD"


@dataclass(frozen=True)
class ManifestSource:
    ref: str
    commit: str
    data: bytes
    digest: str


@dataclass(frozen=True)
class LoadedManifest:
    source: ManifestSource
    manifest: Manifest


@dataclass(frozen=True)
class GitDirs:
    git_dir: str
    common_dir: str


def _git(
    workspace: str, *args: str, environ: Mapping[str, str]
) -> subprocess.CompletedProcess[bytes]:
    env = {key: environ[key] for key in ("PATH", "HOME") if key in environ}
    env.update({"LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"})
    argv = ["git", "-c", "core.fsmonitor=false", "-C", workspace, *args]
    try:
        return subprocess.run(argv, capture_output=True, check=False, env=env)
    except OSError as exc:
        raise HarnessError(
            f"cannot run git: {exc}", remedy="install git and put it on PATH"
        ) from exc


def _first_line(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace").strip()
    return text.splitlines()[0] if text else "no output"


def _checked(workspace: str, *args: str, environ: Mapping[str, str], what: str) -> bytes:
    done = _git(workspace, *args, environ=environ)
    if done.returncode != 0:
        raise HarnessError(f"cannot {what}: {_first_line(done.stderr)}")
    return done.stdout


def load_manifest(workspace: str, *, ref: str | None, environ: Mapping[str, str]) -> LoadedManifest:
    """Read ``security-arch.yaml`` at the default-branch commit and parse it."""
    if ref is None:
        ref = DEFAULT_MANIFEST_REF
        _checked(
            workspace,
            "symbolic-ref",
            "-q",
            DEFAULT_MANIFEST_REF,
            environ=environ,
            what=f"resolve {DEFAULT_MANIFEST_REF}",
        )
    commit = (
        _checked(
            workspace,
            "rev-parse",
            "--verify",
            "--quiet",
            f"{ref}^{{commit}}",
            environ=environ,
            what=f"resolve {ref} to a commit",
        )
        .decode("ascii", errors="replace")
        .strip()
    )
    data = _checked(
        workspace,
        "cat-file",
        "blob",
        f"{commit}:{MANIFEST_FILENAME}",
        environ=environ,
        what=f"read {MANIFEST_FILENAME} at {commit[:12]}",
    )
    try:
        manifest = Manifest.from_yaml(data.decode("utf-8"))
    except ValueError as exc:
        raise HarnessError(
            f"{MANIFEST_FILENAME} at {commit[:12]} is not a valid manifest: {exc}"
        ) from exc
    return LoadedManifest(
        source=ManifestSource(
            ref=ref, commit=commit, data=data, digest=hashlib.sha256(data).hexdigest()
        ),
        manifest=manifest,
    )


def resolve_git_dirs(workspace: str, *, environ: Mapping[str, str]) -> GitDirs:
    """The real git directory and common directory (they differ in a linked worktree)."""
    git_dir = _checked(
        workspace, "rev-parse", "--absolute-git-dir", environ=environ, what="find the git directory"
    )
    common = _checked(
        workspace,
        "rev-parse",
        "--path-format=absolute",
        "--git-common-dir",
        environ=environ,
        what="find the git common directory",
    )
    return GitDirs(
        git_dir=os.path.realpath(git_dir.decode("utf-8").strip()),
        common_dir=os.path.realpath(common.decode("utf-8").strip()),
    )
