"""What a review needs beside the model, without a service behind it."""

from __future__ import annotations

from pathlib import Path
from typing import NoReturn

from crossguard_audit import LedgerAuditSink, SqliteChainStore
from crossguard_contracts import Conclusion
from crossguard_pipeline.ports import EligibilityFacts, PatchSandboxRequest
from crossguard_pipeline.types import PullRequestLocator, PullRequestRef

from .errors import EvalError

_CHECK_RUN_ID = 1


class LocalGitHub:
    """Answers for a pull request that exists on this machine only.

    The model step runs for an eligible pull request only, so the facts are those of an author who
    is alone in the repository. The allowlist is not a part of this port: the context of the review
    has to name the same ids.
    """

    def create_check_run(self, pr: PullRequestRef, name: str) -> int:
        return _CHECK_RUN_ID

    def conclude_check_run(self, check_run_id: int, conclusion: Conclusion, summary: str) -> None:
        """Drop the summary. It quotes the case, and the record holds what is scored."""

    def eligibility_facts(self, pr: PullRequestRef) -> EligibilityFacts:
        return EligibilityFacts(
            installation_id=pr.installation_id,
            repository_id=pr.repo_id,
            author_id=pr.author_id,
            head_repo_id=pr.repo_id,
            base_repo_id=pr.repo_id,
            write_collaborator_ids=frozenset({pr.author_id}),
        )

    def pull_request(self, locator: PullRequestLocator, *, attempt: int = 1) -> PullRequestRef:
        """Raise ``LookupError``: an evaluation describes its pull requests itself."""
        raise LookupError("the evaluation has no pull request to look up")


class NoSandbox:
    """Refuses to run anything: the code of a case is third-party code."""

    def run(self, request: PatchSandboxRequest) -> NoReturn:
        raise EvalError("the evaluation runs no code of a case")


def audit_sink(path: Path) -> LedgerAuditSink:
    """The audit store in this file, which is made when it is missing.

    Two runs stay apart because each names a file of its own. A run that goes on names its file
    again and finds what it wrote before.
    """
    # Absolute, because SQLite takes some relative names, such as ``:memory:``, for no file at all.
    path = path.absolute()
    path.parent.mkdir(parents=True, exist_ok=True)
    return LedgerAuditSink(SqliteChainStore(path))
