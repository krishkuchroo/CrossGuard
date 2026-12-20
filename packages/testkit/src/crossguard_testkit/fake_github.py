"""FakeGitHub: records Check Run calls and serves eligibility facts."""

from __future__ import annotations

from dataclasses import dataclass, replace

from crossguard_contracts import Conclusion
from crossguard_pipeline import EligibilityFacts, PullRequestLocator, PullRequestRef


@dataclass
class RecordedCheckRun:
    check_run_id: int
    repo: str
    head_sha: str
    name: str
    status: str = "in_progress"
    conclusion: Conclusion | None = None
    summary: str | None = None


class FakeGitHub:
    """In-memory stand-in for the GitHub API calls the pipeline makes."""

    def __init__(self, *, write_collaborator_ids: frozenset[int] | None = None) -> None:
        self.check_runs: list[RecordedCheckRun] = []
        self.calls: list[tuple[str, int]] = []
        self._write_collaborator_ids = write_collaborator_ids
        self._pull_requests: dict[tuple[str, int], PullRequestRef] = {}
        self._next_id = 1

    def add_pull_request(self, pr: PullRequestRef) -> None:
        """Make a pull request known to ``pull_request``."""
        self._pull_requests[(pr.repo, pr.pr_number)] = pr

    def pull_request(self, locator: PullRequestLocator, *, attempt: int = 1) -> PullRequestRef:
        """The pull request added under the locator's repo and number, or ``KeyError``."""
        known = self._pull_requests[(locator.repo, locator.pr_number)]
        return replace(known, attempt=attempt, entry=locator.entry)

    def create_check_run(self, pr: PullRequestRef, name: str) -> int:
        check_run_id = self._next_id
        self._next_id += 1
        self.check_runs.append(
            RecordedCheckRun(
                check_run_id=check_run_id, repo=pr.repo, head_sha=pr.head_sha, name=name
            )
        )
        self.calls.append(("create_check_run", check_run_id))
        return check_run_id

    def conclude_check_run(self, check_run_id: int, conclusion: Conclusion, summary: str) -> None:
        run = self.get(check_run_id)
        if run.status == "completed":
            raise AssertionError(f"check run {check_run_id} concluded twice")
        run.status = "completed"
        run.conclusion = conclusion
        run.summary = summary
        self.calls.append(("conclude_check_run", check_run_id))

    def eligibility_facts(self, pr: PullRequestRef) -> EligibilityFacts:
        collaborators = self._write_collaborator_ids
        return EligibilityFacts(
            installation_id=pr.installation_id,
            repository_id=pr.repo_id,
            author_id=pr.author_id,
            head_repo_id=pr.head_repo_id,
            base_repo_id=pr.repo_id,
            write_collaborator_ids=frozenset({pr.author_id})
            if collaborators is None
            else collaborators,
        )

    def get(self, check_run_id: int) -> RecordedCheckRun:
        for run in self.check_runs:
            if run.check_run_id == check_run_id:
                return run
        raise KeyError(check_run_id)

    @property
    def in_progress(self) -> list[RecordedCheckRun]:
        return [run for run in self.check_runs if run.status != "completed"]
