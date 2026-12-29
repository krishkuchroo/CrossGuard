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
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from crossguard_contracts import Manifest

from .base import HarnessError
from .own_git import ALWAYS_OFF, GitRefused, as_options, base_environment, prepare
from .paths import find_executable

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


_WHY = "the manifest is read from the default branch, never from the working tree"
_REMEDY_REF = "fetch it, or name a ref that exists with --manifest-ref <ref>"
_REMEDY_COMMIT_FILE = f"commit {MANIFEST_FILENAME} to the default branch"
_REMEDY_FIX_FILE = f"fix {MANIFEST_FILENAME} on the default branch"


def check_manifest_ref(ref: str) -> str:
    """Refuse a ref that git could read as an option or that holds whitespace or control bytes."""
    if ref == "":
        raise HarnessError(
            "the manifest ref is empty", remedy="pass a branch, tag or commit to --manifest-ref"
        )
    if ref.startswith("-"):
        raise HarnessError(
            f"the manifest ref {ref!r} starts with '-' and would be read as a git option",
            remedy="name a branch, tag or commit that does not start with '-'",
        )
    if any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in ref):
        raise HarnessError(
            f"the manifest ref {ref!r} holds whitespace or a control character",
            remedy="name a branch, tag or commit without whitespace",
        )
    return ref


def _git_executable(workspace: str, environ: Mapping[str, str]) -> str:
    """The git the launcher runs: an absolute PATH entry outside the workspace, as a realpath."""
    found = find_executable("git", path_env=environ.get("PATH", ""), workspace=workspace)
    if found is None:
        raise HarnessError(
            "cannot find git on an absolute PATH entry outside the workspace",
            remedy="install git and put its directory on PATH as an absolute entry",
        )
    return found


def _start(
    executable: str, workspace: str, arguments: Sequence[str], env: Mapping[str, str]
) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            [executable, "-C", workspace, *arguments],
            capture_output=True,
            check=False,
            env=dict(env),
            stdin=subprocess.DEVNULL,
        )
    except OSError as exc:
        raise HarnessError(
            f"cannot run git: {exc}", remedy="install git and put it on PATH"
        ) from exc


def _git(
    workspace: str, *args: str, environ: Mapping[str, str]
) -> subprocess.CompletedProcess[bytes]:
    """Run git in the workspace; it starts nothing of the project (``own_git``)."""
    executable = _git_executable(workspace, environ)
    env = {key: environ[key] for key in ("PATH", "HOME") if key in environ}

    def run(arguments: Sequence[str], given: Mapping[str, str]) -> bytes | None:
        done = _start(executable, workspace, arguments, given)
        return done.stdout if done.returncode == 0 else None

    try:
        prepared = prepare(run, workspace, env)
    except GitRefused as refused:
        raise HarnessError(
            f"git is not run in {workspace!r}: {refused.text}",
            remedy="look at `git config --list --show-origin` and take out what leads into the "
            "project; a session could change it",
        ) from refused
    return _start(executable, workspace, [*prepared.options, *args], prepared.environ)


def _first_line(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace").strip()
    return text.splitlines()[0] if text else "no output"


def _checked(workspace: str, *args: str, environ: Mapping[str, str], what: str) -> bytes:
    done = _git(workspace, *args, environ=environ)
    if done.returncode != 0:
        raise HarnessError(f"cannot {what}: {_first_line(done.stderr)}")
    return done.stdout


def _require_work_tree(workspace: str, environ: Mapping[str, str]) -> None:
    # Asked before the settings are looked at: elsewhere there are none, and this reads no more
    # than where the repository is.
    executable = _git_executable(workspace, environ)
    env = base_environment(
        {key: environ[key] for key in ("PATH", "HOME") if key in environ}, workspace
    )
    options = as_options(ALWAYS_OFF)
    done = _start(executable, workspace, [*options, "rev-parse", "--is-inside-work-tree"], env)
    if done.returncode != 0 or done.stdout.strip() != b"true":
        raise HarnessError(
            f"{workspace!r} is not inside a git work tree, and {_WHY}",
            remedy="run inside a git work tree or pass --workspace",
        )


def _first_error_line(exc: Exception) -> str:
    text = str(exc).strip()
    return text.splitlines()[0] if text else type(exc).__name__


def load_manifest(workspace: str, *, ref: str | None, environ: Mapping[str, str]) -> LoadedManifest:
    """Read ``security-arch.yaml`` at the default-branch commit and parse it.

    There is no fallback: when the commit or the file is unavailable the launch is refused.
    """
    if ref is not None:
        check_manifest_ref(ref)
    _require_work_tree(workspace, environ)
    if ref is None:
        ref = DEFAULT_MANIFEST_REF
        named = _git(workspace, "symbolic-ref", "-q", DEFAULT_MANIFEST_REF, environ=environ)
        if named.returncode != 0:
            raise HarnessError(
                f"{DEFAULT_MANIFEST_REF} is not set, so the default branch is unknown, and {_WHY}",
                remedy="run `git remote set-head origin --auto`, or pass --manifest-ref <ref>",
            )
    resolved = _git(
        workspace, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", environ=environ
    )
    commit = resolved.stdout.decode("ascii", errors="replace").strip()
    if resolved.returncode != 0 or not commit:
        raise HarnessError(
            f"the manifest ref {ref!r} does not resolve to a commit", remedy=_REMEDY_REF
        )
    short = commit[:12]
    blob = _git(workspace, "cat-file", "blob", f"{commit}:{MANIFEST_FILENAME}", environ=environ)
    if blob.returncode != 0:
        raise HarnessError(
            f"{MANIFEST_FILENAME} does not exist at {ref!r} ({short}), and {_WHY}",
            remedy=_REMEDY_COMMIT_FILE,
        )
    data = blob.stdout
    try:
        manifest = Manifest.from_yaml(data.decode("utf-8"))
    except Exception as exc:  # any parse failure of bytes read from git means "not a manifest"
        raise HarnessError(
            f"{MANIFEST_FILENAME} at {short} is not a valid manifest: {_first_error_line(exc)}",
            remedy=_REMEDY_FIX_FILE,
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
