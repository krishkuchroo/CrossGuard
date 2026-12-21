"""build_context against FakeServiceGitHub, and the fake's own behaviour."""

from __future__ import annotations

import shutil
import threading
from pathlib import Path

import pytest

import crossguard_testkit
from crossguard_api.config import AllowlistConfig, RepositoryEntry, ServiceConfig
from crossguard_api.context import MANIFEST_PATH, attempt_dir, build_context
from crossguard_api.github_port import (
    Comparison,
    GitHubError,
    IssueComment,
    TreeRefusedError,
)
from crossguard_api.testing import FakeServiceGitHub
from crossguard_contracts import Conclusion, Manifest, ReviewCommandKind
from crossguard_pipeline import ChangedFile, EntryPoint, PullRequestLocator, PullRequestRef

REPO = "example-org/acme-ledger"
HEAD = "a" * 40
BASE = "b" * 40
MERGE_BASE = "c" * 40
FINDING = "F-" + "0" * 12

MANIFEST_TEXT = (
    Path(crossguard_testkit.__file__).parent
    / "fixtures"
    / "manifests"
    / "security-arch.example.yaml"
).read_text(encoding="utf-8")


class RecordingGitHub(FakeServiceGitHub):
    def __init__(self) -> None:
        super().__init__()
        self.file_refs: list[str] = []

    def file_at(self, repo: str, ref: str, path: str) -> str | None:
        self.file_refs.append(ref)
        return super().file_at(repo, ref, path)


def _pr() -> PullRequestRef:
    return PullRequestRef(
        repo=REPO,
        repo_id=5001,
        pr_number=12,
        head_sha=HEAD,
        base_sha=BASE,
        base_ref="main",
        head_repo_id=5001,
        author_id=111,
        installation_id=9001,
    )


def _config(tmp_path: Path) -> ServiceConfig:
    return ServiceConfig(
        app_id=1,
        private_key_file=tmp_path / "key",
        webhook_secret_file=tmp_path / "secret",
        workdir=tmp_path / "work",
        allowlist=AllowlistConfig(
            installation_ids=frozenset({9001}),
            repositories=(RepositoryEntry(id=5001, full_name=REPO),),
            user_ids=frozenset({111}),
        ),
    )


def _seeded(manifest: str | None = MANIFEST_TEXT) -> RecordingGitHub:
    github = RecordingGitHub()
    github.add_pull_request(_pr())
    if manifest is not None:
        github.set_file(REPO, "main", MANIFEST_PATH, manifest)
    github.set_comparison(
        REPO,
        BASE,
        HEAD,
        Comparison(
            merge_base_sha=MERGE_BASE,
            changed_files=(ChangedFile("app/a.py", "modified"),),
            commit_messages=("first", "second"),
        ),
    )
    github.set_tree(REPO, HEAD, {"app/a.py": "head\n"})
    github.set_tree(REPO, MERGE_BASE, {"app/a.py": "base\n"})
    github.set_tree(REPO, "main", {"app/a.py": "default\n", "nested/dir/f.txt": "x"})
    return github


def test_the_manifest_comes_from_the_default_branch_not_the_head(tmp_path: Path) -> None:
    github = _seeded()
    github.set_file(REPO, HEAD, MANIFEST_PATH, "schema_version: '1'\nrules: []\n")
    context = build_context(_pr(), github, _config(tmp_path), tmp_path / "work")
    assert context.manifest == Manifest.from_yaml(MANIFEST_TEXT)
    assert github.file_refs == ["main"]


@pytest.mark.parametrize("text", [None, "key: [unclosed", "just a string", "schema_version: 'x'\n"])
def test_a_missing_or_invalid_manifest_gives_none(tmp_path: Path, text: str | None) -> None:
    github = _seeded(text)
    context = build_context(_pr(), github, _config(tmp_path), tmp_path / "work")
    assert context.manifest is None


def test_a_github_error_while_reading_the_manifest_propagates(tmp_path: Path) -> None:
    github = _seeded()
    github.fail_on("file_at")
    with pytest.raises(GitHubError):
        build_context(_pr(), github, _config(tmp_path), tmp_path / "work")


def test_comparison_fields_and_trees(tmp_path: Path) -> None:
    pr = _pr()
    context = build_context(pr, _seeded(), _config(tmp_path), tmp_path / "work")
    assert context.merge_base_sha == MERGE_BASE
    assert context.changed_files == (ChangedFile("app/a.py", "modified"),)
    assert context.commit_messages == ("first", "second")
    root = attempt_dir(tmp_path / "work", pr.run_id)
    assert context.head_dir == root / "head"
    assert context.merge_base_dir == root / "merge_base"
    assert context.default_branch_dir == root / "default"
    assert (root / "head" / "app" / "a.py").read_text() == "head\n"
    assert (root / "merge_base" / "app" / "a.py").read_text() == "base\n"
    assert (root / "default" / "nested" / "dir" / "f.txt").read_text() == "x"


def test_attempt_dir_is_sixteen_hex_of_the_run_id_hash(tmp_path: Path) -> None:
    name = attempt_dir(tmp_path, _pr().run_id).name
    assert len(name) == 16
    assert set(name) <= set("0123456789abcdef")
    assert attempt_dir(tmp_path, "other") != attempt_dir(tmp_path, _pr().run_id)
    assert attempt_dir(tmp_path, _pr().run_id).parent == tmp_path


def test_commands_keep_comment_order_and_drop_other_comments(tmp_path: Path) -> None:
    github = _seeded()
    for comment_id, author, body in [
        (1, 20, "looks fine to me"),
        (2, 21, f"/crossguard approve {FINDING} reviewed by hand"),
        (3, 22, "/crossguard approve !bad reason"),
        (4, 23, f"/crossguard waive {FINDING} accepted risk\nmore text"),
    ]:
        github.add_comment(REPO, 12, IssueComment(comment_id, author, body))
    context = build_context(_pr(), github, _config(tmp_path), tmp_path / "work")
    assert [(c.kind, c.approver_id, c.comment_id, c.reason) for c in context.commands] == [
        (ReviewCommandKind.APPROVE, 21, 2, "reviewed by hand"),
        (ReviewCommandKind.WAIVE, 23, 4, "accepted risk"),
    ]


def test_allowlist_comes_from_the_config_and_eligibility_is_not_read(tmp_path: Path) -> None:
    github = _seeded()
    config = _config(tmp_path)
    context = build_context(_pr(), github, config, tmp_path / "work")
    assert context.allowlist == config.to_service_allowlist()
    assert "eligibility_facts" not in github.calls
    assert "create_check_run" not in github.calls


def test_a_failed_download_removes_the_attempt_directory(tmp_path: Path) -> None:
    github = _seeded()
    github.fail_on("download_tree")
    with pytest.raises(GitHubError):
        build_context(_pr(), github, _config(tmp_path), tmp_path / "work")
    assert not attempt_dir(tmp_path / "work", _pr().run_id).exists()


def test_a_stale_attempt_directory_is_replaced(tmp_path: Path) -> None:
    root = attempt_dir(tmp_path / "work", _pr().run_id)
    (root / "head").mkdir(parents=True)
    (root / "head" / "stale.txt").write_text("old")
    context = build_context(_pr(), _seeded(), _config(tmp_path), tmp_path / "work")
    assert context.head_dir is not None
    assert not (context.head_dir / "stale.txt").exists()


def test_a_try_that_runs_on_and_the_next_one_leave_each_others_trees_alone(
    tmp_path: Path,
) -> None:
    github, config, workdir = _seeded(), _config(tmp_path), tmp_path / "work"
    root = attempt_dir(workdir, _pr().run_id)
    downloads = 0
    heads_of_the_first: list[Path] = []

    def start_the_next_try(method: str) -> None:
        nonlocal downloads
        downloads += method == "download_tree"
        if downloads == 2:
            downloads += 1  # only once
            build_context(_pr(), github, config, workdir)
            heads_of_the_first.extend(root.glob(".try-*/head/app/a.py"))

    github.hook = start_the_next_try
    with pytest.raises(GitHubError) as caught:
        build_context(_pr(), github, config, workdir)
    assert not isinstance(caught.value, TreeRefusedError)
    assert len(heads_of_the_first) == 1
    assert sorted(path.name for path in root.iterdir()) == ["default", "head", "merge_base"]
    assert (root / "head" / "app" / "a.py").read_text() == "head\n"
    assert (root / "default" / "nested" / "dir" / "f.txt").read_text() == "x"


@pytest.mark.parametrize("slow_in", ["default_branch", "file_at", "compare", "issue_comments"])
def test_a_try_that_is_slow_before_its_download_never_removes_the_next_ones_trees(
    tmp_path: Path, slow_in: str
) -> None:
    github, config, workdir = _seeded(), _config(tmp_path), tmp_path / "work"
    head = attempt_dir(workdir, _pr().run_id) / "head" / "app" / "a.py"
    waiting = True
    there: list[bool] = []

    def finish_the_next_try_first(method: str) -> None:
        nonlocal waiting
        if method == slow_in and waiting:
            waiting = False
            build_context(_pr(), github, config, workdir)
        elif method == "download_tree" and head.parents[1].exists():
            there.append(head.exists())

    github.hook = finish_the_next_try_first
    with pytest.raises(GitHubError, match="faster"):
        build_context(_pr(), github, config, workdir)
    assert there == [True, True, True]  # at each download of the slow try
    assert head.read_text() == "head\n"


def test_a_failure_before_the_download_leaves_no_directory(tmp_path: Path) -> None:
    github, workdir = _seeded(), tmp_path / "work"
    github.fail_on("compare")
    with pytest.raises(GitHubError):
        build_context(_pr(), github, _config(tmp_path), workdir)
    assert not attempt_dir(workdir, _pr().run_id).exists()


def test_a_directory_removed_under_a_try_is_not_the_commits_fault(tmp_path: Path) -> None:
    github, workdir = _seeded(), tmp_path / "work"

    def remove_it(method: str) -> None:
        if method == "download_tree":
            shutil.rmtree(attempt_dir(workdir, _pr().run_id))
            raise TreeRefusedError("files are missing")

    github.hook = remove_it
    with pytest.raises(GitHubError) as caught:
        build_context(_pr(), github, _config(tmp_path), workdir)
    assert not isinstance(caught.value, TreeRefusedError)


# ---------------------------------------------------------------- the fake itself


def test_fake_check_runs_record_state_and_refuse_a_second_conclusion() -> None:
    github = FakeServiceGitHub()
    check_run_id = github.create_check_run(_pr(), "CrossGuard")
    assert [run.check_run_id for run in github.in_progress] == [check_run_id]
    assert [(r.status, r.conclusion) for r in github.check_runs(REPO, HEAD, "CrossGuard")] == [
        ("in_progress", None)
    ]
    github.conclude_check_run(check_run_id, Conclusion.SUCCESS, "fine")
    assert github.in_progress == []
    assert github.get(check_run_id).summary == "fine"
    with pytest.raises(AssertionError):
        github.conclude_check_run(check_run_id, Conclusion.FAILURE, "again")
    with pytest.raises(AssertionError):
        github.abort_check_run(check_run_id, "cancelled", "again")
    seeded = github.seed_check_run(REPO, BASE, "CrossGuard", "in_progress")
    github.abort_check_run(seeded, "timed_out", "stale")
    assert github.get(seeded).conclusion == "timed_out"


def test_fake_pull_requests_and_default_eligibility() -> None:
    github = FakeServiceGitHub()
    github.add_pull_request(_pr())
    assert [(p.number, p.head_sha) for p in github.open_pull_requests(REPO)] == [(12, HEAD)]
    locator = PullRequestLocator.for_reconciler(
        repo=REPO, repo_id=5001, pr_number=12, installation_id=9001
    )
    pr = github.pull_request(locator, attempt=4)
    assert (pr.attempt, pr.entry) == (4, EntryPoint.RECONCILER)
    facts = github.eligibility_facts(_pr())
    assert (facts.author_id, facts.repository_id, facts.write_collaborator_ids) == (
        111,
        5001,
        frozenset({111}),
    )
    with pytest.raises(GitHubError):
        github.pull_request(
            PullRequestLocator.for_reconciler(
                repo=REPO, repo_id=5001, pr_number=99, installation_id=None
            )
        )


def test_fake_failure_injection_is_per_method_and_optionally_per_repo() -> None:
    github = FakeServiceGitHub()
    github.fail_on("default_branch", "other/repo")
    assert github.default_branch(REPO) == "main"
    with pytest.raises(GitHubError):
        github.default_branch("other/repo")
    github.fail_on("compare")
    with pytest.raises(GitHubError):
        github.compare(REPO, BASE, HEAD)


def test_fake_hook_runs_before_each_method_and_can_block_one_call() -> None:
    entered = threading.Event()
    release = threading.Event()
    seen: list[str] = []

    def hook(name: str) -> None:
        seen.append(name)
        if name == "default_branch":
            entered.set()
            assert release.wait(5)

    github = FakeServiceGitHub(hook=hook)
    results: list[str] = []
    worker = threading.Thread(target=lambda: results.append(github.default_branch(REPO)))
    worker.start()
    assert entered.wait(5)
    assert github.open_pull_requests(REPO) == ()  # other calls proceed while one is held
    release.set()
    worker.join(5)
    assert results == ["main"]
    assert seen == ["default_branch", "open_pull_requests"]
