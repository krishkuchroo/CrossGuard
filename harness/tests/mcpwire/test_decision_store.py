"""The session-local decision store: the agent copy, from hash-checked lines only."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from pydantic import JsonValue

from crossguard_contracts import (
    AuditEventDraft,
    Check,
    DecisionRecord,
    PolicyOutcome,
    Subject,
    SubjectKind,
    Surface,
    new_event_id,
)
from crossguard_harness import decision_store
from crossguard_harness.audit_sink import SessionAuditSink
from crossguard_harness.decision_store import AUDIT_LOG_NAMES, SessionDecisionStore

PDP_LOG, PROXY_LOG = AUDIT_LOG_NAMES
DETAIL = "DETAIL-TEXT-FOR-THE-CHECK"
WOULD_CHANGE = "WOULD-CHANGE-TEXT"
REASON = "REASON-TEXT"


def _record_json(subject_id: str, *, rule_id: str = "git.push.denied") -> JsonValue:
    record = DecisionRecord(
        decision=PolicyOutcome.DENY,
        rule_id=rule_id,
        subject=Subject(kind=SubjectKind.TOOL_CALL, id=subject_id),
        checks=[Check(name="session_untainted", passed=False, detail=DETAIL)],
        would_change_if=WOULD_CHANGE,
        audit_event_id=new_event_id(),
    )
    return record.model_dump(mode="json", exclude={"audit_event_id"}, exclude_none=True)


def _emit(path: Path, body: dict[str, JsonValue]) -> str:
    sink = SessionAuditSink.open(str(path))
    event = sink.emit(
        AuditEventDraft(
            ts=datetime(2026, 1, 1, tzinfo=UTC),
            surface=Surface.DECISION,
            trace_id="harness:t",
            span_id="span",
            run_id="harness:t",
            repo="workspace:x",
            component="harness.pdp",
            body=body,
            chain_id="harness:t",
        )
    )
    return str(event.event_id)


def _decision(path: Path, subject_id: str, *, rule_id: str = "git.push.denied") -> str:
    return _emit(
        path,
        {
            "decision_record": _record_json(subject_id, rule_id=rule_id),
            "reason": REASON,
            "effective_decision": "deny",
        },
    )


def _store(session_dir: str) -> SessionDecisionStore:
    return SessionDecisionStore(session_dir)


def test_a_decision_is_found_by_its_event_id(short_dir: str) -> None:
    event_id = _decision(Path(short_dir, PDP_LOG), "tc:s1:3")
    found = _store(short_dir).get(event_id)
    assert found is not None
    assert found.rule_id == "git.push.denied"
    assert str(found.audit_event_id) == event_id
    assert found.subject.id == "tc:s1:3"


def test_a_decision_is_found_by_its_subject_id(short_dir: str) -> None:
    event_id = _decision(Path(short_dir, PDP_LOG), "tc:s1:3")
    found = _store(short_dir).get("tc:s1:3")
    assert found is not None
    assert str(found.audit_event_id) == event_id


def test_an_event_id_is_found_in_other_spellings_of_the_uuid(short_dir: str) -> None:
    event_id = _decision(Path(short_dir, PDP_LOG), "tc:s1:3")
    assert _store(short_dir).get(event_id.upper()) is not None
    assert _store(short_dir).get(UUID(event_id).hex) is not None


def test_only_the_agent_copy_comes_back(short_dir: str) -> None:
    _decision(Path(short_dir, PDP_LOG), "tc:s1:3")
    found = _store(short_dir).get("tc:s1:3")
    assert found is not None
    text = found.model_dump_json()
    parsed: dict[str, Any] = json.loads(text)
    assert {"rule_id", "subject", "checks"} <= set(parsed)
    assert parsed["checks"] == [{"name": "session_untainted", "passed": False}]
    for forbidden in (DETAIL, WOULD_CHANGE, REASON, "would_change_if", "detail", "reason"):
        assert forbidden not in text


def test_an_event_in_the_proxy_chain_is_found_too(short_dir: str) -> None:
    event_id = _decision(
        Path(short_dir, PROXY_LOG), "tc:proxy:1", rule_id="proxy.pr_head_not_pushed"
    )
    by_event = _store(short_dir).get(event_id)
    by_subject = _store(short_dir).get("tc:proxy:1")
    assert by_event is not None and by_subject is not None
    assert by_event.rule_id == "proxy.pr_head_not_pushed"
    assert by_subject.audit_event_id == by_event.audit_event_id


def test_the_later_of_two_events_with_one_subject_id_wins(short_dir: str) -> None:
    path = Path(short_dir, PDP_LOG)
    _decision(path, "tc:s1:3", rule_id="first.rule")
    second = _decision(path, "tc:s1:3", rule_id="second.rule")
    found = _store(short_dir).get("tc:s1:3")
    assert found is not None
    assert (found.rule_id, str(found.audit_event_id)) == ("second.rule", second)


def test_the_proxy_chain_is_later_than_the_pdp_chain(short_dir: str) -> None:
    _decision(Path(short_dir, PDP_LOG), "tc:s1:3", rule_id="pdp.rule")
    _decision(Path(short_dir, PROXY_LOG), "tc:s1:3", rule_id="proxy.rule")
    found = _store(short_dir).get("tc:s1:3")
    assert found is not None and found.rule_id == "proxy.rule"


def test_a_line_whose_hash_does_not_match_is_skipped(short_dir: str) -> None:
    path = Path(short_dir, PDP_LOG)
    _decision(path, "tc:s1:3", rule_id="honest.rule")
    forged_id = _decision(path, "tc:s1:3", rule_id="honest.rule")
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    lines[1] = lines[1].replace("honest.rule", "forged.rule")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    found = _store(short_dir).get("tc:s1:3")
    assert found is not None and found.rule_id == "honest.rule"
    assert str(found.audit_event_id) != forged_id
    assert _store(short_dir).get(forged_id) is None


def test_invalid_lines_events_without_a_record_and_missing_files_are_skipped(
    short_dir: str,
) -> None:
    path = Path(short_dir, PDP_LOG)
    plain = _emit(path, {"note": "no decision here"})
    wanted = _decision(path, "tc:s1:4")
    with path.open("ab") as handle:
        handle.write(b"{not json\n\xff\xfe\n[1, 2]\n\n")
    assert not Path(short_dir, PROXY_LOG).exists()
    assert _store(short_dir).get(plain) is None
    found = _store(short_dir).get(wanted)
    assert found is not None and found.subject.id == "tc:s1:4"


def test_a_record_that_does_not_validate_is_skipped(short_dir: str) -> None:
    path = Path(short_dir, PDP_LOG)
    bad = _emit(path, {"decision_record": {"rule_id": "x"}})
    assert _store(short_dir).get(bad) is None


@pytest.mark.parametrize(
    "identifier", ["", "has space", "line\nbreak", "trailing\n", " lead", "a" * 300, "<tag>"]
)
def test_an_identifier_that_is_not_one_reads_nothing(
    short_dir: str, monkeypatch: pytest.MonkeyPatch, identifier: str
) -> None:
    def refuse(path: str) -> list[str]:
        raise AssertionError("a file was read for an invalid identifier")

    monkeypatch.setattr(decision_store, "_read_log", refuse)
    assert _store(short_dir).get(identifier) is None


def test_a_symlinked_audit_file_is_not_followed(short_dir: str, real_tmp: Path) -> None:
    real = real_tmp / "elsewhere.jsonl"
    _decision(real, "tc:s1:3")
    os.symlink(real, os.path.join(short_dir, PDP_LOG))
    assert _store(short_dir).get("tc:s1:3") is None


def test_a_second_log_name_exists_for_the_proxy_chain() -> None:
    assert AUDIT_LOG_NAMES == ("audit.jsonl", "proxy-audit.jsonl")
