"""Taint sources, sequence gaps, mode and headless, and no way to clear a label."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import pytest

from crossguard_contracts import PolicyMode, PolicyOutcome
from crossguard_harness.pdp import ACCEPTED_OPERATIONS, SESSION_MISMATCH_RULE
from crossguard_harness.pdp_config import PdpConfig
from crossguard_harness.policy_engine import ENGINE_UNAVAILABLE_RULE
from crossguard_harness.taint_store import (
    FOREIGN_ROOT_SESSION,
    NO_ROOT_SESSION,
    SEQ_GAP,
    STARTED_MARKER_NAME,
    STORE_MISSING,
    STORE_UNREADABLE,
    TAINT_STORE_NAME,
    TaintStore,
)

from .conftest import FakeEngine, MakePdp, MakeRequest, fake_verdict

_CLOCK = datetime(2026, 1, 1, tzinfo=UTC)
_ROOT = "a" * 32


def _lines(path: Path) -> set[str]:
    """The labels on every line of a store file that reads as a label."""
    found: set[str] = set()
    for raw in path.read_bytes().splitlines():
        try:
            found.add(json.loads(raw)["label"])
        except (ValueError, KeyError, TypeError):
            continue
    return found


def _document_labels(document: Mapping[str, object]) -> set[str]:
    session = document["session"]
    assert isinstance(session, dict)
    labels = cast("list[object]", session["labels"])
    return {str(label) for label in labels}


def _request_labels(document: Mapping[str, object]) -> list[str]:
    request = document["request"]
    assert isinstance(request, dict)
    labels = cast("list[object]", request["arg_labels"])
    return [str(label) for label in labels]


def test_the_engine_already_sees_the_taint_that_the_request_causes(
    make_pdp: MakePdp, make_request: MakeRequest
) -> None:
    on_disk: list[set[str]] = []
    built = make_pdp()

    def look(document: Mapping[str, object]) -> None:
        on_disk.append(_lines(built.taint_path))
        assert "web_fetch" in _document_labels(document)

    built.engine.on_evaluate = look
    built.pdp.decide(make_request(tool="WebFetch", arg_labels=["web_fetch"]))
    assert on_disk == [{"web_fetch"}]


def test_a_secret_path_is_labelled_by_the_pdp_itself(
    make_pdp: MakePdp, make_request: MakeRequest, pdp_workspace: str
) -> None:
    built = make_pdp()
    built.pdp.decide(
        make_request(tool="Read", args={"paths": [os.path.join(pdp_workspace, ".env")]})
    )
    assert _request_labels(built.engine.documents[0]) == ["secret_path"]


def test_a_caller_label_that_taints_is_kept_and_recorded(
    make_pdp: MakePdp, make_request: MakeRequest
) -> None:
    built = make_pdp()
    built.pdp.decide(make_request(arg_labels=["untracked_file"]))
    assert _lines(built.taint_path) == {"untracked_file"}
    assert _request_labels(built.engine.documents[0]) == ["untracked_file"]


def test_a_request_without_a_root_session_taints(
    make_pdp: MakePdp, make_request: MakeRequest
) -> None:
    built = make_pdp()
    built.pdp.decide(make_request(root_session=None))
    assert _lines(built.taint_path) == {NO_ROOT_SESSION}
    assert _document_labels(built.engine.documents[0]) == {NO_ROOT_SESSION}


def test_a_request_with_another_root_session_taints(
    make_pdp: MakePdp, make_request: MakeRequest
) -> None:
    built = make_pdp()
    built.pdp.decide(make_request(root_session="b" * 32))
    assert _lines(built.taint_path) == {FOREIGN_ROOT_SESSION}


def test_an_unbroken_sequence_does_not_taint(make_pdp: MakePdp, make_request: MakeRequest) -> None:
    built = make_pdp()
    for seq in (0, 1, 2):
        built.pdp.decide(make_request(seq=seq))
    assert _lines(built.taint_path) == set()


def test_a_gap_left_while_the_pdp_was_unreachable_taints(
    make_pdp: MakePdp, make_request: MakeRequest
) -> None:
    built = make_pdp()
    for seq in (0, 1, 4):
        built.pdp.decide(make_request(seq=seq))
    assert _lines(built.taint_path) == {SEQ_GAP}


def test_a_new_session_id_must_start_at_zero(make_pdp: MakePdp, make_request: MakeRequest) -> None:
    built = make_pdp()
    built.pdp.decide(make_request(session_id="s9", seq=3))
    assert _lines(built.taint_path) == {SEQ_GAP}


def test_an_out_of_order_number_is_a_gap(make_pdp: MakePdp, make_request: MakeRequest) -> None:
    built = make_pdp()
    for seq in (0, 1, 3, 2):
        built.pdp.decide(make_request(seq=seq))
    assert _lines(built.taint_path) == {SEQ_GAP}


def test_each_session_id_has_its_own_counter(make_pdp: MakePdp, make_request: MakeRequest) -> None:
    built = make_pdp()
    built.pdp.decide(make_request(session_id="a", seq=0))
    built.pdp.decide(make_request(session_id="b", seq=0))
    built.pdp.decide(make_request(session_id="a", seq=1))
    assert _lines(built.taint_path) == set()


def test_the_last_seen_number_is_the_maximum(make_pdp: MakePdp, make_request: MakeRequest) -> None:
    built = make_pdp()
    for seq in (0, 1, 5):
        built.pdp.decide(make_request(seq=seq))
    built.pdp.decide(make_request(seq=2))
    built.pdp.decide(make_request(seq=6))
    checks = built.audit_path.read_text(encoding="utf-8").splitlines()
    in_order: list[bool] = []
    for line in checks:
        record = json.loads(line)["body"]["decision_record"]
        in_order.append(next(c["passed"] for c in record["checks"] if c["name"] == "seq_in_order"))
    assert in_order == [True, True, False, False, True]


def test_labels_only_grow(make_pdp: MakePdp, make_request: MakeRequest) -> None:
    built = make_pdp()
    previous: set[str] = set()
    tools = ["Read", "WebFetch", "Read", "Bash", "Read"]
    for index in range(30):
        tool = tools[index % len(tools)]
        labels = ["web_fetch"] if tool == "WebFetch" else []
        built.pdp.decide(make_request(tool=tool, seq=index, arg_labels=labels))
        current = _document_labels(built.engine.documents[-1])
        assert previous <= current
        previous = current
    assert "web_fetch" in previous


def test_a_deleted_store_taints_and_is_written_again(
    make_pdp: MakePdp, make_request: MakeRequest
) -> None:
    built = make_pdp()
    built.pdp.decide(make_request(arg_labels=["web_fetch"]))
    built.taint_path.unlink()
    built.pdp.decide(make_request(seq=1))
    assert STORE_MISSING in _document_labels(built.engine.documents[-1])
    assert _lines(built.taint_path) == {STORE_MISSING, "web_fetch", "outside.web_fetch"}


def test_a_store_with_a_bad_line_taints_and_keeps_the_valid_labels(
    pdp_session_dir: str,
) -> None:
    path = Path(pdp_session_dir, TAINT_STORE_NAME)
    path.write_bytes(
        b'{"label": "web_fetch", "root_session": "x", "ts": "t"}\nnot json\n\xff\xfe\n{"a": 1}\n'
    )
    store = TaintStore.open(pdp_session_dir, _ROOT, clock=lambda: _CLOCK)
    assert store.labels() == {"web_fetch", STORE_UNREADABLE}
    assert _lines(path) == {"web_fetch", STORE_UNREADABLE}


def test_a_torn_last_line_is_unreadable_and_the_next_label_starts_a_new_line(
    pdp_session_dir: str,
) -> None:
    path = Path(pdp_session_dir, TAINT_STORE_NAME)
    path.write_bytes(b'{"label": "mcp_call", "root_session": "x", "ts": "t"}\n{"label": "web_')
    store = TaintStore.open(pdp_session_dir, _ROOT, clock=lambda: _CLOCK)
    assert store.labels() == {"mcp_call", STORE_UNREADABLE}
    assert _lines(path) == {"mcp_call", STORE_UNREADABLE}


def test_reopening_reloads_earlier_labels(pdp_session_dir: str) -> None:
    first = TaintStore.open(pdp_session_dir, _ROOT, clock=lambda: _CLOCK)
    first.add(["web_fetch", SEQ_GAP])
    second = TaintStore.open(pdp_session_dir, _ROOT, clock=lambda: _CLOCK)
    assert second.labels() == {"web_fetch", SEQ_GAP}


def test_a_fresh_session_has_an_empty_store_and_the_started_marker(pdp_session_dir: str) -> None:
    store = TaintStore.open(pdp_session_dir, _ROOT, clock=lambda: _CLOCK)
    assert store.labels() == frozenset()
    assert Path(pdp_session_dir, TAINT_STORE_NAME).read_bytes() == b""
    assert Path(pdp_session_dir, STARTED_MARKER_NAME).exists()


def test_a_missing_store_with_the_marker_present_is_tainted(pdp_session_dir: str) -> None:
    TaintStore.open(pdp_session_dir, _ROOT, clock=lambda: _CLOCK)
    Path(pdp_session_dir, TAINT_STORE_NAME).unlink()
    store = TaintStore.open(pdp_session_dir, _ROOT, clock=lambda: _CLOCK)
    assert store.labels() == {STORE_MISSING}
    assert _lines(Path(pdp_session_dir, TAINT_STORE_NAME)) == {STORE_MISSING}


def test_each_stored_line_names_the_label_the_root_session_and_a_time(
    pdp_session_dir: str,
) -> None:
    store = TaintStore.open(pdp_session_dir, _ROOT, clock=lambda: _CLOCK)
    store.add(["web_fetch"])
    path = Path(pdp_session_dir, TAINT_STORE_NAME)
    assert json.loads(path.read_text(encoding="utf-8")) == {
        "label": "web_fetch",
        "root_session": _ROOT,
        "ts": _CLOCK.isoformat(),
    }
    assert os.stat(path).st_mode & 0o777 == 0o600


def test_the_only_operations_are_decide_and_ran() -> None:
    assert frozenset({"decide", "ran"}) == ACCEPTED_OPERATIONS


@pytest.mark.parametrize(
    "operation",
    [
        "clear_taint",
        "remove_label",
        "untaint",
        "reset",
        "reset_seq",
        "approve",
        "set_mode",
        "",
    ],
)
def test_no_operation_clears_resets_approves_or_changes_the_mode(
    make_pdp: MakePdp, make_request: MakeRequest, operation: str
) -> None:
    built = make_pdp()
    built.pdp.decide(make_request(arg_labels=["web_fetch"]))
    before_taint = built.taint_path.read_bytes()
    before_audit = built.audit_path.read_bytes()
    with_input = {"op": operation, "input": make_request().model_dump(mode="json")}
    assert json.loads(built.pdp.handle_line(json.dumps(with_input).encode())) == {
        "error": "unknown_op"
    }
    assert json.loads(built.pdp.handle_line(json.dumps({"op": operation}).encode())) == {
        "error": "unknown_op"
    }
    assert built.taint_path.read_bytes() == before_taint
    assert built.audit_path.read_bytes() == before_audit
    built.pdp.decide(make_request(seq=1))
    assert "web_fetch" in _document_labels(built.engine.documents[-1])


def test_the_taint_store_has_no_member_that_removes_anything() -> None:
    public = {name for name in dir(TaintStore) if not name.startswith("_")}
    assert public == {"open", "path", "labels", "add", "check_present"}


def test_audit_only_records_the_deny_and_allows(
    make_pdp: MakePdp, make_request: MakeRequest, pdp_config: PdpConfig
) -> None:
    built = make_pdp(
        config=pdp_config.model_copy(update={"mode": PolicyMode.AUDIT_ONLY}),
        engine=FakeEngine(verdict=fake_verdict(PolicyOutcome.DENY)),
    )
    decision = built.pdp.decide(make_request())
    assert decision.decision is PolicyOutcome.DENY
    assert decision.effective_decision is PolicyOutcome.ALLOW
    assert decision.mode is PolicyMode.AUDIT_ONLY


def test_headless_turns_require_approval_into_deny(
    make_pdp: MakePdp, make_request: MakeRequest, pdp_config: PdpConfig
) -> None:
    built = make_pdp(
        config=pdp_config.model_copy(update={"headless": True}),
        engine=FakeEngine(verdict=fake_verdict(PolicyOutcome.REQUIRE_APPROVAL)),
    )
    decision = built.pdp.decide(make_request())
    assert decision.decision is PolicyOutcome.REQUIRE_APPROVAL
    assert decision.effective_decision is PolicyOutcome.DENY


def test_interactive_enforce_keeps_require_approval(
    make_pdp: MakePdp, make_request: MakeRequest
) -> None:
    built = make_pdp(engine=FakeEngine(verdict=fake_verdict(PolicyOutcome.REQUIRE_APPROVAL)))
    decision = built.pdp.decide(make_request())
    assert decision.effective_decision is PolicyOutcome.REQUIRE_APPROVAL
    assert decision.mode is PolicyMode.ENFORCE


def test_an_engine_that_raises_gives_a_deny(make_pdp: MakePdp, make_request: MakeRequest) -> None:
    built = make_pdp(engine=FakeEngine(error=RuntimeError("opa exploded")))
    decision = built.pdp.decide(make_request())
    assert decision.rule_id == ENGINE_UNAVAILABLE_RULE
    assert decision.effective_decision is PolicyOutcome.DENY
    assert "opa exploded" not in decision.reason


@pytest.mark.parametrize(
    ("override", "named"),
    [
        ({"profile": "other"}, "profile"),
        ({"manifest_digest": "2" * 64}, "manifest_digest"),
    ],
)
def test_a_request_for_another_profile_or_manifest_is_denied_without_the_engine(
    make_pdp: MakePdp, make_request: MakeRequest, override: dict[str, str], named: str
) -> None:
    built = make_pdp()
    decision = built.pdp.decide(make_request(**override))
    assert decision.rule_id == SESSION_MISMATCH_RULE
    assert decision.effective_decision is PolicyOutcome.DENY
    assert named in decision.reason
    assert built.engine.documents == []
    assert len(built.audit_path.read_text(encoding="utf-8").splitlines()) == 1
