"""An in-memory ``ServiceGitHub`` for tests of the service and its drivers.

Self-contained on purpose: the runtime package never imports the testkit. It records what was
asked of GitHub, lets a test seed what GitHub would answer, injects a failure into any method
and calls an optional hook at the start of every method so a test can hold a run in place.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from typing import Literal

from crossguard_contracts import Conclusion
from crossguard_pipeline import EligibilityFacts, PullRequestLocator, PullRequestRef

from .github_port import (
    CheckRunInfo,
    Comparison,
    GitHubError,
    IssueComment,
    OpenPullRequest,
)


@dataclass
class FakeCheckRun:
    check_run_id: int
    repo: str
    head_sha: str
    name: str
    status: str = "in_progress"
    conclusion: str | None = None
    summary: str | None = None
    external_id: str | None = None


class FakeServiceGitHub:
    def __init__(self, *, hook: Callable[[str], None] | None = None) -> None:
        self.hook = hook
        self.calls: list[str] = []
        self.check_run_list: list[FakeCheckRun] = []
        self._lock = threading.Lock()
        self._next_id = 1
        self._pull_requests: dict[tuple[str, int], PullRequestRef] = {}
        self._open: dict[str, list[OpenPullRequest]] = {}
        self._default_branches: dict[str, str] = {}
        self._files: dict[tuple[str, str, str], str] = {}
        self._comparisons: dict[tuple[str, str, str], Comparison] = {}
        self._comments: dict[tuple[str, int], list[IssueComment]] = {}
        self._trees: dict[tuple[str, str], dict[str, str]] = {}
        self._eligibility: EligibilityFacts | None = None
        self._failures: set[tuple[str, str | None]] = set()

    # ------------------------------------------------------------ seeding

    def add_pull_request(self, pr: PullRequestRef, *, open_: bool = True) -> None:
        with self._lock:
            self._pull_requests[(pr.repo, pr.pr_number)] = pr
            if open_:
                listed = self._open.setdefault(pr.repo, [])
                listed[:] = [p for p in listed if p.number != pr.pr_number]
                listed.append(OpenPullRequest(pr.pr_number, pr.head_sha))

    def set_default_branch(self, repo: str, name: str) -> None:
        with self._lock:
            self._default_branches[repo] = name

    def set_file(self, repo: str, ref: str, path: str, text: str) -> None:
        with self._lock:
            self._files[(repo, ref, path)] = text

    def set_comparison(self, repo: str, base_sha: str, head_sha: str, value: Comparison) -> None:
        with self._lock:
            self._comparisons[(repo, base_sha, head_sha)] = value

    def add_comment(self, repo: str, pr_number: int, comment: IssueComment) -> None:
        with self._lock:
            self._comments.setdefault((repo, pr_number), []).append(comment)

    def set_tree(self, repo: str, ref: str, files: Mapping[str, str]) -> None:
        with self._lock:
            self._trees[(repo, ref)] = dict(files)

    def set_eligibility(self, facts: EligibilityFacts | None) -> None:
        with self._lock:
            self._eligibility = facts

    def seed_check_run(
        self,
        repo: str,
        head_sha: str,
        name: str,
        status: str,
        conclusion: str | None = None,
        external_id: str | None = None,
    ) -> int:
        with self._lock:
            run = FakeCheckRun(
                self._take_id(), repo, head_sha, name, status, conclusion, external_id=external_id
            )
            self.check_run_list.append(run)
            return run.check_run_id

    def fail_on(self, method: str, repo: str | None = None) -> None:
        """Make ``method`` (for ``repo``, or for every repository) raise ``GitHubError``."""
        with self._lock:
            self._failures.add((method, repo))

    def recover(self) -> None:
        """Undo every ``fail_on``."""
        with self._lock:
            self._failures.clear()

    # ------------------------------------------------------------ inspection

    @property
    def in_progress(self) -> list[FakeCheckRun]:
        with self._lock:
            return [run for run in self.check_run_list if run.status != "completed"]

    def get(self, check_run_id: int) -> FakeCheckRun:
        with self._lock:
            return self._get(check_run_id)

    # ------------------------------------------------------------ internals

    def _take_id(self) -> int:
        check_run_id = self._next_id
        self._next_id += 1
        return check_run_id

    def _get(self, check_run_id: int) -> FakeCheckRun:
        for run in self.check_run_list:
            if run.check_run_id == check_run_id:
                return run
        raise GitHubError("unknown check run id")

    def _enter(self, method: str, repo: str | None = None) -> None:
        # the hook runs outside the lock so a test can block one call and use the others
        if self.hook is not None:
            self.hook(method)
        with self._lock:
            self.calls.append(method)
            if (method, None) in self._failures or (method, repo) in self._failures:
                raise GitHubError(f"injected failure: {method}")

    # ------------------------------------------------------------ GitHubPort

    def create_check_run(self, pr: PullRequestRef, name: str) -> int:
        self._enter("create_check_run", pr.repo)
        with self._lock:
            run = FakeCheckRun(self._take_id(), pr.repo, pr.head_sha, name, external_id=pr.run_id)
            self.check_run_list.append(run)
            return run.check_run_id

    def _finish(self, check_run_id: int, conclusion: str, summary: str) -> None:
        with self._lock:
            run = self._get(check_run_id)
            if run.status == "completed":
                raise AssertionError(f"check run {check_run_id} concluded twice")
            run.status = "completed"
            run.conclusion = conclusion
            run.summary = summary

    def conclude_check_run(self, check_run_id: int, conclusion: Conclusion, summary: str) -> None:
        self._enter("conclude_check_run")
        self._finish(check_run_id, conclusion.value, summary)

    def abort_check_run(
        self, check_run_id: int, conclusion: Literal["cancelled", "timed_out"], summary: str
    ) -> None:
        self._enter("abort_check_run")
        self._finish(check_run_id, conclusion, summary)

    def eligibility_facts(self, pr: PullRequestRef) -> EligibilityFacts:
        self._enter("eligibility_facts", pr.repo)
        with self._lock:
            if self._eligibility is not None:
                return self._eligibility
            stored = self._pull_requests.get((pr.repo, pr.pr_number), pr)
            return EligibilityFacts(
                installation_id=stored.installation_id,
                repository_id=stored.repo_id,
                author_id=stored.author_id,
                head_repo_id=stored.head_repo_id,
                base_repo_id=stored.repo_id,
                write_collaborator_ids=frozenset({stored.author_id}),
            )

    def pull_request(self, locator: PullRequestLocator, *, attempt: int = 1) -> PullRequestRef:
        self._enter("pull_request", locator.repo)
        with self._lock:
            known = self._pull_requests.get((locator.repo, locator.pr_number))
        if known is None:
            raise GitHubError("unknown pull request")
        return replace(known, attempt=attempt, entry=locator.entry)

    # ------------------------------------------------------------ ServiceGitHub

    def open_pull_requests(self, repo: str) -> tuple[OpenPullRequest, ...]:
        self._enter("open_pull_requests", repo)
        with self._lock:
            return tuple(self._open.get(repo, ()))

    def check_runs(
        self, repo: str, head_sha: str, name: str, *, all_runs: bool = False
    ) -> tuple[CheckRunInfo, ...]:
        # like GitHub: by default only the latest run of the name, with ``all_runs`` every run
        self._enter("check_runs", repo)
        with self._lock:
            runs = [
                run
                for run in self.check_run_list
                if (run.repo, run.head_sha, run.name) == (repo, head_sha, name)
            ]
            if not all_runs:
                runs = runs[-1:]
            return tuple(
                CheckRunInfo(run.check_run_id, run.status, run.conclusion, run.external_id)
                for run in runs
            )

    def default_branch(self, repo: str) -> str:
        self._enter("default_branch", repo)
        with self._lock:
            return self._default_branches.get(repo, "main")

    def file_at(self, repo: str, ref: str, path: str) -> str | None:
        self._enter("file_at", repo)
        with self._lock:
            return self._files.get((repo, ref, path))

    def compare(self, repo: str, base_sha: str, head_sha: str) -> Comparison:
        self._enter("compare", repo)
        with self._lock:
            return self._comparisons.get((repo, base_sha, head_sha), Comparison(base_sha, (), ()))

    def issue_comments(self, repo: str, pr_number: int) -> tuple[IssueComment, ...]:
        self._enter("issue_comments", repo)
        with self._lock:
            return tuple(self._comments.get((repo, pr_number), ()))

    def download_tree(self, repo: str, sha: str, dest: Path) -> Path:
        self._enter("download_tree", repo)
        with self._lock:
            files = dict(self._trees.get((repo, sha), {}))
        dest.mkdir(parents=True)
        for name, text in files.items():
            relative = PurePosixPath(name)
            if relative.is_absolute() or ".." in relative.parts:
                raise GitHubError("unsafe path in a seeded tree")
            target = dest.joinpath(*relative.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        return dest


class FakeClock:
    """A monotonic clock a test moves by hand."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds
