"""The session audit chain and the body of a decision's audit event."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

from crossguard_contracts import (
    AuditEventDraft,
    DecisionRecord,
    PolicyOutcome,
    SubjectKind,
    Surface,
    verify_stored_chain,
)
from crossguard_harness.audit_sink import AUDIT_LOG_NAME, AuditLogBroken, SessionAuditSink

from .conftest import ROOT, MakePdp, MakeRequest


def _draft(index: int) -> AuditEventDraft:
    return AuditEventDraft(
        ts=datetime(2026, 1, 1, tzinfo=UTC),
        surface=Surface.DECISION,
        trace_id="harness:t",
        span_id=f"span-{index}",
        run_id="harness:t",
        repo="workspace:x",
        component="harness.pdp",
        body={"n": index},
        chain_id="harness:t",
    )


def test_the_chain_continues_after_a_reopen(pdp_session_dir: str) -> None:
    path = os.path.join(pdp_session_dir, AUDIT_LOG_NAME)
    first = SessionAuditSink.open(path)
    first.emit(_draft(0))
    first.emit(_draft(1))
    second = SessionAuditSink.open(path)
    event = second.emit(_draft(2))
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    assert verify_stored_chain(lines)
    assert [json.loads(line)["seq"] for line in lines] == [0, 1, 2]
    assert event.seq == 2
    assert os.stat(path).st_mode & 0o777 == 0o600


def test_a_changed_byte_stops_the_log_from_opening(pdp_session_dir: str) -> None:
    path = Path(pdp_session_dir, AUDIT_LOG_NAME)
    sink = SessionAuditSink.open(str(path))
    sink.emit(_draft(0))
    sink.emit(_draft(1))
    sink.emit(_draft(2))
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[1] = lines[1].replace('"n":1', '"n":9')
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(AuditLogBroken):
        SessionAuditSink.open(str(path))


def test_a_torn_last_line_stops_the_log_from_opening(pdp_session_dir: str) -> None:
    path = Path(pdp_session_dir, AUDIT_LOG_NAME)
    SessionAuditSink.open(str(path)).emit(_draft(0))
    with path.open("ab") as handle:
        handle.write(b'{"seq": 1')
    with pytest.raises(AuditLogBroken):
        SessionAuditSink.open(str(path))


def test_a_symlinked_log_is_refused(pdp_session_dir: str) -> None:
    target = Path(pdp_session_dir, "elsewhere")
    target.write_text("", encoding="utf-8")
    link = Path(pdp_session_dir, AUDIT_LOG_NAME)
    link.symlink_to(target)
    with pytest.raises(AuditLogBroken):
        SessionAuditSink.open(str(link))


def test_a_command_line_does_not_reach_the_log(
    make_pdp: MakePdp, make_request: MakeRequest
) -> None:
    built = make_pdp()
    built.pdp.decide(
        make_request(
            tool="Bash",
            args={"argv": ["curl", "https://x.invalid/tok-123"], "url_host": "x.invalid"},
        )
    )
    text = built.audit_path.read_text(encoding="utf-8")
    assert "tok-123" not in text
    body = json.loads(text.splitlines()[0])["body"]
    assert body["request"]["args"]["argv"] is None
    assert body["request"]["argv_tokens"] == 2
    assert body["request"]["caller_arg_labels"] == []
    assert "unlisted_bash_command" in body["request"]["arg_labels"]


def test_a_call_without_a_command_has_no_token_count(
    make_pdp: MakePdp, make_request: MakeRequest
) -> None:
    built = make_pdp()
    built.pdp.decide(make_request())
    body = json.loads(built.audit_path.read_text(encoding="utf-8").splitlines()[0])["body"]
    assert body["request"]["argv_tokens"] is None


def test_the_body_holds_a_decision_record_that_names_the_event(
    make_pdp: MakePdp, make_request: MakeRequest
) -> None:
    built = make_pdp()
    decision = built.pdp.decide(make_request(session_id="s1", seq=0))
    event = json.loads(built.audit_path.read_text(encoding="utf-8").splitlines()[0])
    assert event["event_id"] == str(decision.audit_event_id)
    assert event["chain_id"] == event["run_id"] == event["trace_id"] == f"harness:{ROOT}"
    assert event["surface"] == "decision"
    assert event["component"] == "harness.pdp"
    body = event["body"]
    record = DecisionRecord(**body["decision_record"], audit_event_id=event["event_id"])
    assert record.subject.kind is SubjectKind.TOOL_CALL
    assert record.subject.id == "tc:s1:0"
    assert record.decision is PolicyOutcome.ALLOW
    assert {check.name: check.passed for check in record.checks} == {
        "root_session_matches": True,
        "seq_in_order": True,
        "session_untainted": True,
        "engine_answered": True,
    }
    assert body["effective_decision"] == "allow"
    assert body["mode"] == "enforce"
    assert body["policy_bundle_version"] == built.config.policy_bundle_version


def test_the_checks_say_what_failed(make_pdp: MakePdp, make_request: MakeRequest) -> None:
    built = make_pdp()
    built.pdp.decide(make_request(root_session="b" * 32, seq=3, arg_labels=["web_fetch"]))
    body = json.loads(built.audit_path.read_text(encoding="utf-8").splitlines()[0])["body"]
    passed = {c["name"]: c["passed"] for c in body["decision_record"]["checks"]}
    assert passed == {
        "root_session_matches": False,
        "seq_in_order": False,
        "session_untainted": False,
        "engine_answered": True,
    }
    assert body["tainted"] is True
    assert set(body["session_labels"]) == {"web_fetch", "foreign_root_session", "seq_gap"}


def test_a_session_id_that_is_not_an_identifier_gets_a_hashed_subject(
    make_pdp: MakePdp, make_request: MakeRequest
) -> None:
    built = make_pdp()
    built.pdp.decide(make_request(session_id="has space", seq=0))
    body = json.loads(built.audit_path.read_text(encoding="utf-8").splitlines()[0])["body"]
    subject = body["decision_record"]["subject"]["id"]
    assert subject.startswith("tc:sha256-")
    assert subject.endswith(":0")
    assert "has space" not in subject


def test_a_sink_that_fails_gives_no_decision(make_pdp: MakePdp, make_request: MakeRequest) -> None:
    built = make_pdp()
    built.audit_path.unlink(missing_ok=True)
    os.mkdir(built.audit_path)  # the log can no longer be opened for appending
    with pytest.raises(OSError):
        built.pdp.decide(make_request())
    answer = built.pdp.handle_line(
        json.dumps({"op": "decide", "input": make_request().model_dump(mode="json")}).encode()
    )
    assert json.loads(answer) == {"error": "internal_error"}
