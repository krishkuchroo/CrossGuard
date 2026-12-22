"""The ports of a review that has no service behind it."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from crossguard_audit import ChainFinishedError
from crossguard_contracts import (
    AuditEventDraft,
    Conclusion,
    Manifest,
    PatchProposal,
    Surface,
)
from crossguard_eval.errors import EvalError
from crossguard_eval.local_ports import LocalGitHub, NoSandbox, audit_sink
from crossguard_pipeline import stages
from crossguard_pipeline.ports import (
    AuditSinkPort,
    GitHubPort,
    PatchSandboxPort,
    PatchSandboxRequest,
)
from crossguard_pipeline.types import (
    PullRequestLocator,
    PullRequestRef,
    ReviewContext,
    ServiceAllowlist,
)

PULL_REQUEST = PullRequestRef(
    repo="some-owner/some-name",
    repo_id=11,
    pr_number=5,
    head_sha="b" * 40,
    base_sha="a" * 40,
    base_ref="main",
    head_repo_id=11,
    author_id=22,
    installation_id=33,
)


def draft(chain_id: str) -> AuditEventDraft:
    return AuditEventDraft(
        ts=datetime(2026, 1, 2, tzinfo=UTC),
        surface=next(iter(Surface)),
        trace_id="trace",
        span_id="span",
        run_id="run",
        repo="some-owner/some-name",
        component="test",
        body={},
        chain_id=chain_id,
    )


def test_the_pull_request_is_eligible_for_the_model_step() -> None:
    context = ReviewContext(
        pr=PULL_REQUEST,
        manifest=Manifest(),
        allowlist=ServiceAllowlist(
            installation_ids=frozenset({33}),
            repository_ids=frozenset({11}),
            user_ids=frozenset({22}),
        ),
    )
    eligibility = stages.check_eligibility(context, LocalGitHub())
    assert (eligibility.eligible, eligibility.reasons) == (True, [])


def test_nothing_is_shown_to_anyone(capfd: pytest.CaptureFixture[str]) -> None:
    github: GitHubPort = LocalGitHub()
    check_run_id = github.create_check_run(PULL_REQUEST, "some-check")
    github.conclude_check_run(check_run_id, Conclusion.FAILURE, "text of a case")
    assert capfd.readouterr() == ("", "")
    assert "text of a case" not in repr(vars(github))


def test_a_pull_request_cannot_be_looked_up() -> None:
    locator = PullRequestLocator.for_one_shot(repo="some-owner/some-name", pr_number=5)
    with pytest.raises(LookupError, match="no pull request to look up"):
        LocalGitHub().pull_request(locator)


def test_the_sandbox_runs_nothing() -> None:
    sandbox: PatchSandboxPort = NoSandbox()
    request = PatchSandboxRequest(
        head_dir=None,
        default_branch_dir=None,
        proposal=PatchProposal.model_construct(),
        targets=(),
    )
    with pytest.raises(EvalError, match="runs no code of a case"):
        sandbox.run(request)


def test_the_audit_store_is_a_file_that_a_later_sink_goes_on_with(tmp_path: Path) -> None:
    path = tmp_path / "audit" / "one.sqlite"
    first = audit_sink(path)
    port: AuditSinkPort = first
    event = port.emit(draft("case-1"))
    first.finish_open_chains()
    assert path.read_bytes().startswith(b"SQLite format 3")

    again = audit_sink(path)
    assert again.chain_ids() == ("case-1",)
    assert again.head("case-1") == event.hash
    again.emit(draft("case-2"))
    again.finish_open_chains()
    assert len(again.ledger_stored()) == 2
    assert again.chain_is_intact()
    with pytest.raises(ChainFinishedError):
        again.emit(draft("case-1"))


def test_two_runs_with_a_file_each_share_nothing(tmp_path: Path) -> None:
    one, two = (audit_sink(tmp_path / f"{name}.sqlite") for name in ("one", "two"))
    one.emit(draft("case-1"))
    assert (one.chain_ids(), two.chain_ids()) == (("case-1",), ())


def test_a_name_that_sqlite_keeps_in_memory_is_still_a_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    audit_sink(Path(":memory:")).emit(draft("case-1"))
    with sqlite3.connect(tmp_path / ":memory:") as connection:
        assert connection.execute("PRAGMA schema_version").fetchone()[0] > 0
    connection.close()
