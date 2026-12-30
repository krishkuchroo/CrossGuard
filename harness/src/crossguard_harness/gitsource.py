"""Read the manifest from the repository's default branch, never from the working tree.

The anchor is the commit that ``refs/remotes/origin/HEAD`` names (or ``--manifest-ref``).
A pull request or a checked-out branch changes the working tree, not that ref, so the
manifest that decides what the session may do cannot be edited from inside the session.
Only git plumbing runs, with no shell and a minimal environment, because the launcher
runs git outside any sandbox against a repository it does not trust.
"""

from __future__ import annotations

import hashlib
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from crossguard_contracts import Manifest

from .base import HarnessError
from .own_git import (
    ALWAYS_OFF,
    GitPlace,
    GitRefused,
    RunGit,
    as_options,
    base_environment,
    find_place,
    prepare,
)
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


_REMEDY_SETTINGS = (
    "look at `git config --list --show-origin` and take out what leads into the project; a session "
    "could change it"
)
_REMEDY_PLACE = (
    "look for files such as HEAD, config, objects and refs in the workspace that make a repository "
    "of it, or start at the top of the repository"
)


def _environment(environ: Mapping[str, str]) -> dict[str, str]:
    return {key: environ[key] for key in ("PATH", "HOME") if key in environ}


def _runner(workspace: str, environ: Mapping[str, str]) -> RunGit:
    executable = _git_executable(workspace, environ)

    def run(arguments: Sequence[str], given: Mapping[str, str]) -> bytes | None:
        done = _start(executable, workspace, arguments, given)
        return done.stdout if done.returncode == 0 else None

    return run


def find_git_place(workspace: str, *, environ: Mapping[str, str]) -> GitPlace:
    """The repository of the workspace. Found once, before the session; all later calls name it."""
    _require_work_tree(workspace, environ)
    try:
        return find_place(_runner(workspace, environ), workspace, _environment(environ))
    except GitRefused as refused:
        raise HarnessError(
            f"git is not run in {workspace!r}: {refused.text}", remedy=_REMEDY_PLACE
        ) from refused


def _git(
    workspace: str, place: GitPlace, *args: str, environ: Mapping[str, str]
) -> subprocess.CompletedProcess[bytes]:
    """Run git in the repository of ``place``; it starts nothing of the project (``own_git``)."""
    try:
        prepared = prepare(_runner(workspace, environ), workspace, _environment(environ), place)
    except GitRefused as refused:
        raise HarnessError(
            f"git is not run in {workspace!r}: {refused.text}", remedy=_REMEDY_SETTINGS
        ) from refused
    executable = _git_executable(workspace, environ)
    return _start(executable, workspace, [*prepared.options, *args], prepared.environ)


def _require_work_tree(workspace: str, environ: Mapping[str, str]) -> None:
    # Asked before the settings are looked at: elsewhere there are none, and this reads no more
    # than where the repository is.
    executable = _git_executable(workspace, environ)
    env = base_environment(_environment(environ), workspace)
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
    place = find_git_place(workspace, environ=environ)
    if ref is None:
        ref = DEFAULT_MANIFEST_REF
        named = _git(workspace, place, "symbolic-ref", "-q", DEFAULT_MANIFEST_REF, environ=environ)
        if named.returncode != 0:
            raise HarnessError(
                f"{DEFAULT_MANIFEST_REF} is not set, so the default branch is unknown, and {_WHY}",
                remedy="run `git remote set-head origin --auto`, or pass --manifest-ref <ref>",
            )
    resolved = _git(
        workspace, place, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", environ=environ
    )
    commit = resolved.stdout.decode("ascii", errors="replace").strip()
    if resolved.returncode != 0 or not commit:
        raise HarnessError(
            f"the manifest ref {ref!r} does not resolve to a commit", remedy=_REMEDY_REF
        )
    short = commit[:12]
    blob = _git(
        workspace, place, "cat-file", "blob", f"{commit}:{MANIFEST_FILENAME}", environ=environ
    )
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
    place = find_git_place(workspace, environ=environ)
    return GitDirs(git_dir=place.git_dir, common_dir=place.common_dir)
