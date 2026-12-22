"""The review context as a descriptor: stored once, rebuilt inside each activity.

The descriptor holds the pull request's fields, the digest of the default-branch manifest text,
the name of the directory the accepted ``prepare`` downloaded into, the names of the trees in it,
the merge base, the changed files, the digests of the commit messages, the parsed commands and the
allowlist. It holds no path: a tree's directory is derived from this worker's own
``checkouts_root``, a checkout name that must match the run id (``checkouts.checkout_path``) and a
name from the closed set ``TREE_NAMES``, so a stored descriptor cannot steer a stage to another
directory. A tree that is not there is an error: a stage never runs on a missing tree.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Final

from temporalio.exceptions import CancelledError

from crossguard_api.github_port import Refusal
from crossguard_contracts import Manifest, ReviewCommand
from crossguard_pipeline import (
    ChangedFile,
    PullRequestRef,
    ReviewContext,
    ServiceAllowlist,
)

from .checkouts import checkout_path
from .refs import ContentStore

TREE_NAMES: Final = ("head", "merge_base", "default")
ARTIFACTS_NAME: Final = "artifacts"


class DescriptorError(ValueError):
    """A descriptor does not belong to this run or names a tree that does not exist."""


@dataclass(frozen=True)
class ContextDescriptor:
    pr: PullRequestRef
    check_run_id: int
    manifest_ref: str | None
    checkout: str
    """The directory name of the try that stored this descriptor."""
    trees: tuple[str, ...]
    merge_base_sha: str | None
    changed_files: tuple[ChangedFile, ...]
    commit_message_refs: tuple[str, ...]
    commands: tuple[ReviewCommand, ...]
    allowlist: ServiceAllowlist


@dataclass(frozen=True)
class RefusedReview:
    """Stored by ``prepare`` for a pull request that cannot be reviewed; ``abort`` publishes it."""

    run_id: str
    check_run_id: int
    reason: Refusal


def rebuild(
    descriptor: ContextDescriptor,
    *,
    run_id: str,
    store: ContentStore,
    checkouts_root: Path,
) -> ReviewContext:
    """The ``ReviewContext`` a stage runs on; every directory comes from ``checkouts_root``."""
    if descriptor.pr.run_id != run_id:
        raise DescriptorError("the descriptor belongs to another run")
    if any(name not in TREE_NAMES for name in descriptor.trees):
        raise DescriptorError("the descriptor names a tree that does not exist")
    root = checkout_path(checkouts_root, run_id, descriptor.checkout)
    if root is None:
        raise DescriptorError("the descriptor names a checkout that is not this run's")
    if not all((root / name).is_dir() for name in descriptor.trees):
        raise DescriptorError("a tree is missing")

    def tree(name: str) -> Path | None:
        return root / name if name in descriptor.trees else None

    manifest: Manifest | None = None
    if descriptor.manifest_ref is not None:
        text = store.get(descriptor.manifest_ref)
        try:
            manifest = Manifest.from_yaml(text)
        except (CancelledError, MemoryError):
            raise  # this worker's trouble; the text may be good
        except Exception:
            manifest = None
    return ReviewContext(
        pr=descriptor.pr,
        manifest=manifest,
        head_dir=tree("head"),
        merge_base_dir=tree("merge_base"),
        default_branch_dir=tree("default"),
        merge_base_sha=descriptor.merge_base_sha,
        commit_messages=tuple(store.get(ref) for ref in descriptor.commit_message_refs),
        changed_files=descriptor.changed_files,
        commands=descriptor.commands,
        allowlist=descriptor.allowlist,
        artifact_dir=root / ARTIFACTS_NAME,
    )
