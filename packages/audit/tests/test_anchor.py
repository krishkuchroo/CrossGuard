"""The git anchor: round trip in a temporary repository, pinned identity, no hooks."""

from __future__ import annotations

import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from crossguard_audit import (
    ANCHORS_FILE,
    LEDGER_CHAIN_ID,
    AnchorError,
    AnchorRecord,
    ChainHead,
    GitAnchorRepo,
    LedgerAuditSink,
    MemoryChainStore,
    ledger_head_from_stored,
)
from crossguard_contracts import AuditEventDraft, Surface


def _draft(chain_id: str) -> AuditEventDraft:
    return AuditEventDraft(
        ts=datetime.now(UTC),
        surface=Surface.OPERATIONAL,
        trace_id=uuid4().hex,
        span_id=uuid4().hex[:16],
        run_id=chain_id,
        repo="example-org/acme-ledger",
        pr_number=7,
        commit_sha="1" * 40,
        component="test.audit",
        body={"stage": "scan", "status": "completed"},
        chain_id=chain_id,
    )


def _finished_sink(*chain_ids: str) -> LedgerAuditSink:
    sink = LedgerAuditSink(MemoryChainStore())
    for chain_id in chain_ids:
        sink.emit(_draft(chain_id))
        sink.finish_chain(chain_id)
    return sink


def _ledger_head(sink: LedgerAuditSink) -> ChainHead:
    head = ledger_head_from_stored(sink.ledger_stored())
    assert head is not None
    return head


def _git(path: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", *args], cwd=path, check=True, capture_output=True, text=True, shell=False
    )
    return done.stdout.strip()


def test_round_trip(tmp_path: Path) -> None:
    repo = GitAnchorRepo(tmp_path / "anchors")
    repo.init()
    repo.init()
    assert repo.records() == ()
    assert repo.last() is None
    sink = _finished_sink("chain-a")
    first_head = _ledger_head(sink)
    record = repo.anchor(first_head)
    assert record is not None
    assert record.ledger_seq == 0
    assert record.ledger_hash == first_head.hash
    assert repo.records() == (record,)
    assert repo.anchor(first_head) is None
    assert len(repo.records()) == 1

    sink.emit(_draft("chain-b"))
    sink.finish_chain("chain-b")
    second_head = _ledger_head(sink)
    second = repo.anchor(second_head)
    assert second is not None
    assert second.ledger_seq == 1
    assert repo.records() == (record, second)
    subject = _git(tmp_path / "anchors", "log", "-1", "--format=%s")
    assert subject == "anchor: ledger seq 1 " + second_head.hash[:12]
    assert _git(tmp_path / "anchors", "rev-list", "--count", "HEAD") == "2"


def test_refusals(tmp_path: Path) -> None:
    repo = GitAnchorRepo(tmp_path / "anchors")
    repo.init()
    sink = _finished_sink("chain-a", "chain-b")
    head = _ledger_head(sink)
    assert repo.anchor(head) is not None

    older = ChainHead(
        chain_id=LEDGER_CHAIN_ID, seq=0, hash="0" * 64, event_id=head.event_id, finished=False
    )
    with pytest.raises(AnchorError):
        repo.anchor(older)
    rewritten = ChainHead(
        chain_id=LEDGER_CHAIN_ID,
        seq=head.seq,
        hash="f" * 64,
        event_id=head.event_id,
        finished=False,
    )
    with pytest.raises(AnchorError):
        repo.anchor(rewritten)
    other = ChainHead(
        chain_id="chain-a", seq=5, hash=head.hash, event_id=head.event_id, finished=False
    )
    with pytest.raises(AnchorError):
        repo.anchor(other)
    assert len(repo.records()) == 1


def test_commit_identity_is_pinned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_AUTHOR_NAME", "Some Person")
    monkeypatch.setenv("GIT_AUTHOR_EMAIL", "some.person@example.org")
    monkeypatch.setenv("GIT_COMMITTER_NAME", "Some Person")
    monkeypatch.setenv("GIT_COMMITTER_EMAIL", "some.person@example.org")
    repo = GitAnchorRepo(tmp_path / "anchors")
    repo.init()
    assert repo.anchor(_ledger_head(_finished_sink("chain-a"))) is not None
    shown = _git(tmp_path / "anchors", "log", "-1", "--format=%an|%ae|%cn|%ce")
    assert (
        shown
        == "crossguard-audit|audit@crossguard.invalid|crossguard-audit|audit@crossguard.invalid"
    )


@pytest.mark.skipif(sys.platform == "win32", reason="the hook scripts are POSIX shell")
def test_repository_hooks_do_not_run(tmp_path: Path) -> None:
    root = tmp_path / "anchors"
    repo = GitAnchorRepo(root)
    repo.init()
    marker = tmp_path / "hook-ran"
    for name in ("pre-commit", "post-commit", "commit-msg"):
        hook = root / ".git" / "hooks" / name
        hook.write_text(f"#!/bin/sh\ntouch '{marker}'\n", encoding="utf-8")
        hook.chmod(0o755)
    assert repo.anchor(_ledger_head(_finished_sink("chain-a"))) is not None
    assert not marker.exists()


def test_committed_text_is_authoritative(tmp_path: Path) -> None:
    root = tmp_path / "anchors"
    repo = GitAnchorRepo(root)
    repo.init()
    sink = _finished_sink("chain-a")
    first = repo.anchor(_ledger_head(sink))
    assert first is not None
    (root / ANCHORS_FILE).write_text("junk that was never committed\n", encoding="utf-8")
    assert repo.records() == (first,)

    sink.emit(_draft("chain-b"))
    sink.finish_chain("chain-b")
    second = repo.anchor(_ledger_head(sink))
    assert second is not None
    committed = _git(root, "show", f"HEAD:{ANCHORS_FILE}")
    assert "junk" not in committed
    assert committed.splitlines() == [first.to_json_line(), second.to_json_line()]
    assert repo.records() == (first, second)


def test_ledger_head_from_stored() -> None:
    assert ledger_head_from_stored(()) is None
    sink = _finished_sink("chain-a", "chain-b")
    head = _ledger_head(sink)
    assert head.chain_id == LEDGER_CHAIN_ID
    assert head.seq == 1
    assert head.hash == sink.ledger_head()
    assert head.event_id in sink.ledger_stored()[-1]
    stored = list(sink.ledger_stored())
    stored[0] = stored[0].replace("chain-a", "chain-z")
    with pytest.raises(AnchorError):
        ledger_head_from_stored(stored)


def test_a_run_chain_is_not_taken_for_the_ledger() -> None:
    sink = _finished_sink("chain-a")
    with pytest.raises(AnchorError):
        ledger_head_from_stored(sink.stored("chain-a"))


def test_records_needs_a_repository(tmp_path: Path) -> None:
    with pytest.raises(AnchorError):
        GitAnchorRepo(tmp_path).records()


def test_anchor_line_validation() -> None:
    good = AnchorRecord(0, "a" * 64, "id-1", "2026-12-20T00:00:00+00:00")
    assert AnchorRecord.from_json_line(good.to_json_line()) == good
    for line in (
        "not json",
        "[]",
        '{"ledger_seq":0}',
        good.to_json_line().replace('"ledger_seq":0', '"ledger_seq":true'),
        good.to_json_line().replace('"ledger_seq":0', '"ledger_seq":-1'),
        good.to_json_line().replace("a" * 64, "A" * 64),
        good.to_json_line().replace('"id-1"', '""'),
    ):
        with pytest.raises(AnchorError):
            AnchorRecord.from_json_line(line)
