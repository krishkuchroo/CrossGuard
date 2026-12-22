"""What the service needs from GitHub beyond the pipeline's ``GitHubPort``.

``GitHubError`` carries code-written text only: the method, the endpoint template and a
status code. It never carries a response body, a header, a URL with a query or a token.
"""

from __future__ import annotations

import html
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final, Literal, Protocol

from crossguard_pipeline import ChangedFile, GitHubPort


class GitHubError(Exception):
    """A GitHub call failed, or its answer could not be trusted. Nothing is guessed."""


class Refusal(StrEnum):
    """Why a pull request cannot be reviewed, in words that may be published.

    Every text is written here, so a Check Run never repeats one from GitHub or a repository.
    """

    TOO_MANY_FILES = "it changes 300 files or more, and GitHub does not list more than 300"
    TOO_MANY_COMMITS = "GitHub did not list all of its commits"
    ANSWER_TOO_LARGE = "an answer from GitHub that the review needs is larger than CrossGuard reads"
    TREE = (
        "the files GitHub sent for one of its commits are too many, too large or unsafe, or are "
        "not the files of that commit (a .gitattributes file can cause this)"
    )


class ReviewRefusedError(GitHubError):
    """The pull request itself is the reason, so asking again gives the same answer.

    A caller publishes ``refusal_summary`` as the result and does not retry.
    """

    def __init__(self, message: str, reason: Refusal) -> None:
        super().__init__(message)
        self.reason = reason


class TreeRefusedError(ReviewRefusedError):
    """A commit's tree cannot be used: unsafe, too large, or its archive holds something else.

    Raised only for causes that are known to lie in the commit. The usual cause of a difference is
    a ``.gitattributes`` in the commit (``export-ignore``, ``export-subst``, ``ident``,
    ``eol=crlf``, ``working-tree-encoding``).
    """

    def __init__(self, message: str) -> None:
        super().__init__(message, Refusal.TREE)


def refusal_summary(reason: Refusal) -> str:
    """The Check Run summary for ``reason``, escaped."""
    return html.escape(f"CrossGuard cannot review this pull request: {reason.value}.")


NO_REPOSITORY: Final = 0
"""``head_repo_id`` of a pull request whose head repository was deleted. No repository has this
id, so it never equals the base repository's."""


@dataclass(frozen=True)
class OpenPullRequest:
    number: int
    head_sha: str


@dataclass(frozen=True)
class CheckRunInfo:
    check_run_id: int
    status: str
    conclusion: str | None
    external_id: str | None = None
    """The run id of the attempt that created it, as sent in ``external_id``; ``None`` if unset."""


@dataclass(frozen=True)
class Comparison:
    merge_base_sha: str
    changed_files: tuple[ChangedFile, ...]
    commit_messages: tuple[str, ...]


@dataclass(frozen=True)
class IssueComment:
    comment_id: int
    author_id: int
    body: str
    """Untrusted text written by the commenter."""


class ServiceGitHub(GitHubPort, Protocol):
    """The pipeline's port plus the operations only the service performs."""

    def abort_check_run(
        self, check_run_id: int, conclusion: Literal["cancelled", "timed_out"], summary: str
    ) -> None:
        """Complete a Check Run this process will not finish."""
        ...

    def open_pull_requests(self, repo: str) -> tuple[OpenPullRequest, ...]: ...

    def check_runs(
        self, repo: str, head_sha: str, name: str, *, all_runs: bool = False
    ) -> tuple[CheckRunInfo, ...]:
        """The Check Runs named ``name`` on ``head_sha`` that this App created.

        By default GitHub's listing returns only the latest run per name, so a newer attempt
        shadows an older one. With ``all_runs`` every run is returned; a caller that matches runs
        by ``external_id`` needs that.
        """
        ...

    def default_branch(self, repo: str) -> str: ...

    def file_at(self, repo: str, ref: str, path: str) -> str | None:
        """Text of ``path`` at ``ref``, or ``None`` when it does not exist."""
        ...

    def compare(self, repo: str, base_sha: str, head_sha: str) -> Comparison: ...

    def issue_comments(self, repo: str, pr_number: int) -> tuple[IssueComment, ...]:
        """Every comment on the pull request, oldest first."""
        ...

    def download_tree(self, repo: str, sha: str, dest: Path) -> Path:
        """Extract the repository at ``sha`` (a commit sha or a branch name) into ``dest``.

        Raises ``TreeRefusedError`` when that commit's tree is unsafe or too large, or when what
        was downloaded is not exactly that tree.
        """
        ...
