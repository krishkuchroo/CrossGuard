"""create_check_run and conclude_check_run."""

from __future__ import annotations

from html import escape

from crossguard_contracts import RunRecord

from ..ports import GitHubPort
from ..types import CHECK_RUN_NAME, CheckRunHandle, PullRequestRef


def create_check_run(pr: PullRequestRef, github: GitHubPort) -> CheckRunHandle:
    """Create the Check Run ``in_progress`` before any other work."""
    check_run_id = github.create_check_run(pr, CHECK_RUN_NAME)
    return CheckRunHandle(check_run_id=check_run_id, name=CHECK_RUN_NAME)


def conclude_check_run(handle: CheckRunHandle, record: RunRecord, github: GitHubPort) -> None:
    """Publish the conclusion from the run record.

    Stub summary: counts only. The final summary leads with "Why this result",
    then findings by resolution, files not analysed, accepted patches and the
    audit ledger head, all of which the record carries.
    """
    github.conclude_check_run(handle.check_run_id, record.published_conclusion, _summary(record))


def _summary(record: RunRecord) -> str:
    lines = [
        "Why this result",
        f"would_conclude: {record.would_conclude.value}",
        f"published_conclusion: {record.published_conclusion.value}",
        f"findings: {len(record.findings)}",
        f"files not analysed: {len(record.files_not_analysed)}",
    ]
    return escape("\n".join(lines))
