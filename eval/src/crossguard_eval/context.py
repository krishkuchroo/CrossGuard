"""The pipeline's context for a case, made from what a system is given and from nothing else."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Final, Literal

from crossguard_contracts import Manifest
from crossguard_pipeline import PullRequestRef, ReviewContext
from crossguard_pipeline.types import ChangedFile, ServiceAllowlist

from .system import ChangeStatus, PullRequestMaterial

# Invented, because only an installation on GitHub has them. The allowlist holds exactly these, so
# that no case is left out for who opened it.
_REPOSITORY_ID: Final = 1
_AUTHOR_ID: Final = 2
_INSTALLATION_ID: Final = 3
_ALLOWLIST: Final = ServiceAllowlist(
    installation_ids=frozenset({_INSTALLATION_ID}),
    repository_ids=frozenset({_REPOSITORY_ID}),
    user_ids=frozenset({_AUTHOR_ID}),
)
_STATUS: Final[Mapping[ChangeStatus, Literal["added", "modified", "removed"]]] = {
    ChangeStatus.ADDED: "added",
    ChangeStatus.MODIFIED: "modified",
    ChangeStatus.REMOVED: "removed",
}


def manifest_of(pull_request: PullRequestMaterial) -> Manifest | None:
    """The manifest that came with a pull request."""
    data = pull_request.manifest
    return None if data is None else Manifest.from_yaml(data.decode())


def review_context(
    pull_request: PullRequestMaterial, *, artifact_dir: Path, manifest: Manifest | None
) -> ReviewContext:
    """The base tree stands for the merge base and for the default branch: they are one commit."""
    return ReviewContext(
        pr=PullRequestRef(
            repo=pull_request.repo,
            repo_id=_REPOSITORY_ID,
            pr_number=pull_request.number,
            head_sha=pull_request.head_sha,
            base_sha=pull_request.base_sha,
            base_ref="main",
            head_repo_id=_REPOSITORY_ID,
            author_id=_AUTHOR_ID,
            installation_id=_INSTALLATION_ID,
            attempt=pull_request.attempt,
        ),
        manifest=manifest,
        head_dir=pull_request.head_dir,
        merge_base_dir=pull_request.base_dir,
        default_branch_dir=pull_request.base_dir,
        merge_base_sha=pull_request.base_sha,
        changed_files=tuple(
            ChangedFile(path=each.path, status=_STATUS[each.status])
            for each in pull_request.changed_files
        ),
        allowlist=_ALLOWLIST,
        artifact_dir=artifact_dir,
    )
