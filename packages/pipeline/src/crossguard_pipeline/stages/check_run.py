"""create_check_run and conclude_check_run."""

from __future__ import annotations

from html import escape

from ..ports import GitHubPort
from ..types import CHECK_RUN_NAME, CheckRunHandle, GateResult, PullRequestRef


def create_check_run(pr: PullRequestRef, github: GitHubPort) -> CheckRunHandle:
    """Create the Check Run ``in_progress`` before any other work."""
    check_run_id = github.create_check_run(pr, CHECK_RUN_NAME)
    return CheckRunHandle(check_run_id=check_run_id, name=CHECK_RUN_NAME)


def conclude_check_run(handle: CheckRunHandle, result: GateResult, github: GitHubPort) -> None:
    """Publish the conclusion. Stub summary: counts only, no "Why this result" yet."""
    github.conclude_check_run(handle.check_run_id, result.published_conclusion, _summary(result))


def _summary(result: GateResult) -> str:
    lines = [
        "Why this result",
        f"would_conclude: {result.would_conclude.value}",
        f"published_conclusion: {result.published_conclusion.value}",
        f"findings: {len(result.findings)}",
    ]
    return escape("\n".join(lines))
