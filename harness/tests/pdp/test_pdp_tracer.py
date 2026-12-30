"""Tracer: a request crosses the real socket, taints the session, is decided and audited."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import threading
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path

import pytest

from crossguard_contracts import PolicyInput, PolicyMode, PolicyOutcome
from crossguard_harness.audit_sink import AUDIT_LOG_NAME, SessionAuditSink
from crossguard_harness.pdp import PdpServer, PolicyDecisionPoint
from crossguard_harness.pdp_client import SocketPdpClient
from crossguard_harness.pdp_config import PdpConfig
from crossguard_harness.policy_engine import EngineVerdict, ProfileFacts
from crossguard_harness.taint_store import TAINT_STORE_NAME, TaintStore

_NOW = datetime(2026, 1, 1, tzinfo=UTC)
RULE = "fake.tracer_rule"


class _FakeEngine:
    def __init__(self) -> None:
        self.documents: list[Mapping[str, object]] = []

    def evaluate(self, document: Mapping[str, object]) -> EngineVerdict:
        self.documents.append(document)
        return EngineVerdict(
            decision=PolicyOutcome.REQUIRE_APPROVAL,
            rule_id=RULE,
            reason="the fake engine answered",
            would_change_if="the session were not tainted",
        )


@pytest.fixture
def tracer_dir() -> Iterator[str]:
    path = os.path.realpath(tempfile.mkdtemp(prefix="cgt-", dir="/tmp"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def _request() -> PolicyInput:
    return PolicyInput.model_validate(
        {
            "source": "hook",
            "session_id": "s1",
            "root_session": "a" * 32,
            "agent_id": "main",
            "seq": 0,
            "tool": "WebFetch",
            "args": {"url_host": "example.invalid"},
            "args_digest": "0" * 64,
            "arg_labels": ["web_fetch"],
            "profile": "default",
            "manifest_digest": "1" * 64,
        }
    )


def test_a_request_is_tainted_decided_audited_and_answered(tracer_dir: str, real_tmp: Path) -> None:
    config = PdpConfig(
        config_version=1,
        session_dir=tracer_dir,
        workspace_root=str(real_tmp),
        root_session="a" * 32,
        profile="default",
        manifest_digest="1" * 64,
        mode=PolicyMode.ENFORCE,
        headless=False,
        policy_dir="/policy",
        policy_bundle_version="0.0.0+sha256.000000000000",
        opa_path="/opa",
        profile_facts=ProfileFacts(),
    )
    engine = _FakeEngine()
    pdp = PolicyDecisionPoint(
        config,
        engine=engine,
        taint=TaintStore.open(tracer_dir, config.root_session, clock=lambda: _NOW),
        sink=SessionAuditSink(os.path.join(tracer_dir, AUDIT_LOG_NAME)),
    )
    socket_path = os.path.join(tracer_dir, "pdp.sock")
    server = PdpServer(socket_path, pdp)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        decision = SocketPdpClient(socket_path).decide(_request())
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert decision.rule_id == RULE
    assert decision.decision is PolicyOutcome.REQUIRE_APPROVAL
    events = Path(tracer_dir, AUDIT_LOG_NAME).read_text(encoding="utf-8").splitlines()
    assert len(events) == 1
    assert json.loads(events[0])["event_id"] == str(decision.audit_event_id)
    stored = [
        json.loads(line)["label"]
        for line in Path(tracer_dir, TAINT_STORE_NAME).read_text(encoding="utf-8").splitlines()
    ]
    assert stored == ["web_fetch", "outside.web_fetch"]
    session = engine.documents[0]["session"]
    assert isinstance(session, dict)
    assert session["tainted"] is True
