"""Build the ``ReviewContext`` for a pull request from the GitHub API and the default branch.

Nothing that decides what is scanned, trusted or allowed is read from the pull request's head:
the manifest, the default-branch tree, the merge base and the file list come from the default
branch or from GitHub's comparison, and the allowlist comes from the service configuration.
The head tree is downloaded as data to be scanned and is never read for configuration. Comment
commands are read from the API at the start of every run, so a re-run and a reconciler run see
the same set; the gate decides which of them count.
"""

from __future__ import annotations

import contextlib
import hashlib
import shutil
import tempfile
from pathlib import Path
from typing import Final

from crossguard_contracts import Manifest, ReviewCommand
from crossguard_pipeline import PullRequestRef, ReviewContext

from .commands import parse_command
from .config import ServiceConfig
from .github_port import GitHubError, ServiceGitHub

MANIFEST_PATH: Final = "security-arch.yaml"


def attempt_dir(workdir: Path, run_id: str) -> Path:
    """The directory an attempt's trees live in: 16 hex of the run id's SHA-256."""
    return workdir / hashlib.sha256(run_id.encode()).hexdigest()[:16]


def _load_manifest(text: str | None) -> Manifest | None:
    if text is None:
        return None
    try:
        return Manifest.from_yaml(text)
    except Exception:
        # any parse or validation failure is the same fact: there is no usable manifest, and
        # the pipeline turns that into a blocking finding
        return None


def build_context(
    pr: PullRequestRef,
    github: ServiceGitHub,
    config: ServiceConfig,
    workdir: Path,
) -> ReviewContext:
    """Assemble the inputs for one attempt.

    Creates the attempt directory with ``head``, ``merge_base`` and ``default`` trees in it and
    leaves it for the runner to remove. Stale trees with the same run id (a process that died
    mid-run) are replaced. On failure what this call made is removed before the error propagates.

    A driver may give up on a call that takes too long and make another while the first still
    runs. Each therefore removes stale trees before it asks GitHub for anything, downloads into a
    directory of its own and moves the trees into place at the end; the one that comes second
    fails and leaves the other's trees alone. If its directory is gone, the driver ended the
    attempt: that is a plain ``GitHubError``, whatever failed.
    """
    root = attempt_dir(workdir, pr.run_id)
    head, merge_base, default = root / "head", root / "merge_base", root / "default"
    root.mkdir(parents=True, exist_ok=True)
    # before the first request: any later, these can be the trees another try has just finished
    for stale in (head, merge_base, default):
        shutil.rmtree(stale, ignore_errors=True)
    own = Path(tempfile.mkdtemp(prefix=".try-", dir=root))
    try:
        branch = github.default_branch(pr.repo)
        manifest = _load_manifest(github.file_at(pr.repo, branch, MANIFEST_PATH))
        comparison = github.compare(pr.repo, pr.base_sha, pr.head_sha)
        commands: list[ReviewCommand] = []
        for comment in github.issue_comments(pr.repo, pr.pr_number):
            command = parse_command(
                comment.body, approver_id=comment.author_id, comment_id=comment.comment_id
            )
            if command is not None:
                commands.append(command)
        github.download_tree(pr.repo, pr.head_sha, own / head.name)
        github.download_tree(pr.repo, comparison.merge_base_sha, own / merge_base.name)
        github.download_tree(pr.repo, branch, own / default.name)
        try:
            for tree in (head, merge_base, default):
                (own / tree.name).rename(tree)
        except OSError:
            raise GitHubError("another try of this attempt was faster") from None
    except BaseException as exc:
        removed = not own.is_dir()
        shutil.rmtree(own, ignore_errors=True)
        with contextlib.suppress(OSError):
            root.rmdir()  # only if no other try has anything in it
        if removed and isinstance(exc, Exception):
            raise GitHubError("the directory of this attempt was removed") from None
        raise
    own.rmdir()
    return ReviewContext(
        pr=pr,
        manifest=manifest,
        head_dir=head,
        merge_base_dir=merge_base,
        default_branch_dir=default,
        merge_base_sha=comparison.merge_base_sha,
        commit_messages=comparison.commit_messages,
        changed_files=comparison.changed_files,
        commands=tuple(commands),
        allowlist=config.to_service_allowlist(),
    )
