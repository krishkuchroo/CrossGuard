"""The ports the advisory Action hands to the pipeline.

The model and the patch sandbox are never called: both count their calls so the command can
fail loudly if a stage ever reaches them. Eligibility is answered from the event alone, with
no installation and no collaborators, and the command's allowlist is empty, so the
pipeline's eligibility stage cannot answer "eligible".
"""

from __future__ import annotations

from typing import Protocol

from crossguard_contracts import Conclusion, Provider
from crossguard_pipeline import (
    EligibilityFacts,
    LLMError,
    LLMErrorKind,
    LLMRequest,
    LLMResponse,
    PatchSandboxRequest,
    PatchSandboxResult,
    PullRequestLocator,
    PullRequestRef,
)

from .report import ADVISORY_CHECK_NAME, CheckRunRefused, render_summary

__all__ = [
    "ADVISORY_CHECK_NAME",
    "AdvisoryGitHub",
    "CheckRunRefused",
    "CheckRunReporter",
    "NeverCalledLLM",
    "NeverCalledSandbox",
]


class NeverCalledLLM:
    """A model port that refuses every call and counts how often it was asked."""

    def __init__(self) -> None:
        self.calls = 0

    @property
    def provider(self) -> Provider:
        return Provider.CLAUDE_SUBSCRIPTION

    def complete(self, request: LLMRequest) -> LLMResponse:
        del request
        self.calls += 1
        raise LLMError(LLMErrorKind.UNAVAILABLE, "the advisory action never calls a model")


class NeverCalledSandbox:
    """A patch sandbox that applies nothing and counts how often it was asked."""

    def __init__(self) -> None:
        self.calls = 0

    def run(self, request: PatchSandboxRequest) -> PatchSandboxResult:
        del request
        self.calls += 1
        return PatchSandboxResult(patch_applied=False, default_branch_tests_passed=False)


class CheckRunReporter(Protocol):
    """Posts the advisory Check Run. ``report.CheckRunClient`` is the implementation."""

    def create(self, repo: str, head_sha: str) -> int: ...

    def conclude(
        self, repo: str, check_run_id: int, conclusion: Conclusion, summary: str
    ) -> None: ...

    def close(self) -> None: ...


class AdvisoryGitHub:
    """The GitHub port for the Action: no API reads, an optional advisory Check Run.

    ``client`` is ``None`` when the result goes to the step summary only; ``reason`` says why.
    ``reporting`` is one line saying where the result went. A refusal from GitHub drops the
    client and falls back to the step summary; it never raises and never changes the exit code.
    """

    def __init__(self, client: CheckRunReporter | None, reason: str) -> None:
        self._client = client
        self._repo = ""
        self.check_run_id = 0
        self.conclusion: Conclusion | None = None
        self.pipeline_summary = ""
        self.reporting = f"step summary only ({reason})"

    def create_check_run(self, pr: PullRequestRef, name: str) -> int:
        del name  # the pipeline's name is ignored on purpose: see ADVISORY_CHECK_NAME
        self._repo = pr.repo
        if self._client is None:
            return 0
        try:
            self.check_run_id = self._client.create(pr.repo, pr.head_sha)
        except CheckRunRefused as exc:
            self._client = None
            self.reporting = f"step summary only (check run not created: {exc})"
            return 0
        self.reporting = f"check run {self.check_run_id} created, not yet concluded"
        return self.check_run_id

    def conclude_check_run(self, check_run_id: int, conclusion: Conclusion, summary: str) -> None:
        self.conclusion = conclusion
        self.pipeline_summary = summary
        if self._client is None or not check_run_id:
            return
        try:
            self._client.conclude(
                self._repo,
                check_run_id,
                conclusion,
                render_summary(conclusion, summary, ()),
            )
        except CheckRunRefused as exc:
            self.reporting = f"step summary only (check run not concluded: {exc})"
        else:
            self.reporting = f"check run {check_run_id} posted as {ADVISORY_CHECK_NAME}"

    def fail_open_check(self) -> None:
        """Conclude a created, unconcluded Check Run as failure: the run did not finish."""
        if self.conclusion is None and self.check_run_id:
            self.conclude_check_run(
                self.check_run_id, Conclusion.FAILURE, "The advisory run did not finish."
            )

    def close(self) -> None:
        if self._client is not None:
            self._client.close()

    def eligibility_facts(self, pr: PullRequestRef) -> EligibilityFacts:
        return EligibilityFacts(
            installation_id=None,
            repository_id=pr.repo_id,
            author_id=pr.author_id,
            head_repo_id=pr.head_repo_id,
            base_repo_id=pr.repo_id,
            write_collaborator_ids=frozenset(),
        )

    def pull_request(self, locator: PullRequestLocator, *, attempt: int = 1) -> PullRequestRef:
        del locator, attempt
        raise NotImplementedError("the advisory action reads only the pull_request event")
