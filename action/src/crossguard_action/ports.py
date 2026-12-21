"""The ports the advisory Action hands to the pipeline.

The model and the patch sandbox are never called: both count their calls so the command can
fail loudly if a stage ever reaches them. Eligibility is answered from the event alone, with
no installation and no collaborators, and the command's allowlist is empty, so the
pipeline's eligibility stage cannot answer "eligible".
"""

from __future__ import annotations

from typing import Final, Protocol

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

ADVISORY_CHECK_NAME: Final = "CrossGuard (advisory)"
"""Never the pipeline's ``CHECK_RUN_NAME``: this check must not stand in for the App's."""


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


class AdvisoryGitHub:
    """The GitHub port for the Action: no API reads, an optional advisory Check Run.

    ``client`` is ``None`` when the result goes to the step summary only; ``reason`` says why.
    ``reporting`` is one line saying where the result went.
    """

    def __init__(self, client: CheckRunReporter | None, reason: str) -> None:
        self._client = client
        self.check_run_id = 0
        self.conclusion: Conclusion | None = None
        self.pipeline_summary = ""
        self.reporting = f"step summary only ({reason})" if client is None else "not yet posted"
        self._repo = ""

    def create_check_run(self, pr: PullRequestRef, name: str) -> int:
        del name  # the pipeline's name is ignored on purpose: see ADVISORY_CHECK_NAME
        self._repo = pr.repo
        if self._client is None:
            return 0
        self.check_run_id = self._client.create(pr.repo, pr.head_sha)
        return self.check_run_id

    def conclude_check_run(self, check_run_id: int, conclusion: Conclusion, summary: str) -> None:
        self.conclusion = conclusion
        self.pipeline_summary = summary
        del check_run_id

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
