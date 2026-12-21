"""Fixtures for ``why``: sessions whose audit chains were written by the real sink and the real
decision point class (a scripted engine answers), under a harness home in a temporary directory."""

from __future__ import annotations

import io
import json
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from pydantic import JsonValue

from crossguard_contracts import (
    AuditEvent,
    AuditEventDraft,
    Check,
    PolicyDecision,
    PolicyInput,
    PolicyMode,
    PolicyOutcome,
    Surface,
    hash_event_fields,
)
from crossguard_harness.audit_sink import AUDIT_LOG_NAME, SessionAuditSink
from crossguard_harness.cli import HarnessDeps
from crossguard_harness.environment import new_root_session
from crossguard_harness.install import create_session_dir, session_dir_id
from crossguard_harness.pdp import PolicyDecisionPoint
from crossguard_harness.pdp_config import PdpConfig
from crossguard_harness.policy_engine import EngineVerdict, ProfileFacts
from crossguard_harness.proxy_policy import open_proxy_audit
from crossguard_harness.taint_store import TaintStore

START = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
RULE = "fake.rule"


class ScriptedEngine:
    """Answers one verdict, whatever it is asked."""

    def __init__(self, verdict: EngineVerdict) -> None:
        self.verdict = verdict

    def evaluate(self, document: Mapping[str, object]) -> EngineVerdict:
        del document
        return self.verdict


def verdict(
    outcome: PolicyOutcome = PolicyOutcome.DENY,
    *,
    rule_id: str = RULE,
    reason: str = "the scripted engine answered",
    would_change_if: str = "the scripted engine answered differently",
) -> EngineVerdict:
    return EngineVerdict(
        decision=outcome, rule_id=rule_id, reason=reason, would_change_if=would_change_if
    )


class Clock:
    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


@dataclass
class WrittenSession:
    """One session directory with a policy decision point that writes ``audit.jsonl``."""

    home: str
    token: str
    path: str
    session_id: str
    config: PdpConfig
    engine: ScriptedEngine
    clock: Clock
    pdp: PolicyDecisionPoint
    workspace: str
    next_seq: int = 0
    proxy_refusals: list[AuditEvent] = field(default_factory=list[AuditEvent])

    def decide(self, **overrides: Any) -> PolicyDecision:
        fields: dict[str, Any] = {
            "source": "hook",
            "session_id": "s1",
            "root_session": self.token,
            "agent_id": "main",
            "seq": self.next_seq,
            "tool": "Read",
            "args": {},
            "args_digest": "0" * 64,
            "arg_labels": [],
            "profile": "default",
            "manifest_digest": "1" * 64,
        }
        fields.update(overrides)
        request = PolicyInput.model_validate(fields)
        self.next_seq = max(self.next_seq, request.seq + 1)
        return self.pdp.decide(request)

    def proxy_refusal(self, rule_id: str, tool: str, *, reason: str = "refused") -> AuditEvent:
        audit = open_proxy_audit(
            self.path, root_session=self.token, workspace_root=self.workspace, clock=self.clock
        )
        event = audit.refusal(
            rule_id,
            tool=tool,
            reason=reason,
            would_change_if="the call were allowed",
            checks=[Check(name="pinned", passed=True)],
        )
        self.proxy_refusals.append(event)
        return event

    def log_path(self, log_name: str = AUDIT_LOG_NAME) -> str:
        return os.path.join(self.path, log_name)

    def lines(self, log_name: str = AUDIT_LOG_NAME) -> list[str]:
        with open(self.log_path(log_name), encoding="utf-8") as handle:
            return [line for line in handle.read().split("\n") if line]

    def raw(
        self, log_name: str, body: dict[str, JsonValue], *, chain_id: str = "harness:raw"
    ) -> AuditEvent:
        """Seal an arbitrary body onto the named chain, continuing it."""
        sink = SessionAuditSink.open(self.log_path(log_name))
        return sink.emit(
            AuditEventDraft(
                ts=self.clock(),
                surface=Surface.DECISION,
                trace_id=chain_id,
                span_id="raw",
                run_id=chain_id,
                repo="workspace:test",
                component="test.raw",
                body=body,
                chain_id=chain_id,
            )
        )

    def append_stored(self, log_name: str, fields: dict[str, Any]) -> str:
        """Append one hand-sealed stored event (no model involved); returns its event id."""
        lines = self.lines(log_name) if os.path.exists(self.log_path(log_name)) else []
        previous = json.loads(lines[-1])["hash"] if lines else None
        event: dict[str, Any] = {
            "schema_version": "0",
            "ts": "2026-01-01T12:00:00Z",
            "surface": "decision",
            "trace_id": "t",
            "span_id": "s",
            "run_id": "r",
            "repo": "workspace:test",
            "component": "old.component",
            "chain_id": "harness:old",
            "links": [],
            "event_id": "01900000-0000-7000-8000-00000000abcd",
            **fields,
            "seq": len(lines),
            "prev_hash": previous,
        }
        event["hash"] = hash_event_fields(event)
        text = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        with open(self.log_path(log_name), "a", encoding="utf-8") as handle:
            handle.write(text + "\n")
        return str(event["event_id"])

    def rewrite_line(
        self, index: int, edit: Callable[[str], str], log_name: str = "audit.jsonl"
    ) -> None:
        """Replace one stored line by ``edit(line)``; the others stay as written."""
        lines = self.lines(log_name)
        lines[index] = edit(lines[index])
        with open(self.log_path(log_name), "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")

    def drop_line(self, index: int, log_name: str = "audit.jsonl") -> None:
        lines = self.lines(log_name)
        del lines[index]
        with open(self.log_path(log_name), "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")


MakeSession = Callable[..., WrittenSession]


@pytest.fixture
def make_session(harness_home: str, real_tmp: Path) -> MakeSession:
    """Create sessions under the shared harness home; each has its own token and clock."""
    count = 0

    def make(
        *,
        outcome: PolicyOutcome = PolicyOutcome.DENY,
        engine_verdict: EngineVerdict | None = None,
        start: datetime = START,
        mode: PolicyMode = PolicyMode.ENFORCE,
        headless: bool = False,
    ) -> WrittenSession:
        nonlocal count
        count += 1
        token = new_root_session()
        session = create_session_dir(harness_home, token)
        workspace = real_tmp / f"ws{count}"
        workspace.mkdir()
        config = PdpConfig(
            config_version=1,
            session_dir=session.path,
            workspace_root=str(workspace),
            root_session=token,
            profile="default",
            manifest_digest="1" * 64,
            mode=mode,
            headless=headless,
            policy_dir="/policy",
            policy_bundle_version="0.0.0+sha256.000000000000",
            opa_path="/opa",
            secret_paths=(".env",),
            protected_files=("pyproject.toml",),
            profile_facts=ProfileFacts(egress_allowlist=("pypi.org",)),
        )
        engine = ScriptedEngine(engine_verdict or verdict(outcome))
        clock = Clock(start)
        pdp = PolicyDecisionPoint(
            config,
            engine=engine,
            taint=TaintStore.open(session.path, token, clock=clock),
            sink=SessionAuditSink.open(os.path.join(session.path, AUDIT_LOG_NAME)),
            clock=clock,
        )
        assert session_dir_id(token) == os.path.basename(session.path)
        return WrittenSession(
            home=harness_home,
            token=token,
            path=session.path,
            session_id=os.path.basename(session.path),
            config=config,
            engine=engine,
            clock=clock,
            pdp=pdp,
            workspace=str(workspace),
        )

    return make


@dataclass
class Streams:
    deps: HarnessDeps
    out: io.StringIO
    err: io.StringIO


@pytest.fixture
def why_deps(harness_home: str, isolated_home: Path) -> Streams:
    out, err = io.StringIO(), io.StringIO()
    deps = HarnessDeps(
        environ={"PATH": os.environ.get("PATH", ""), "HOME": str(isolated_home)},
        user_home=str(isolated_home),
        harness_home=harness_home,
        stdout=out,
        stderr=err,
    )
    return Streams(deps=deps, out=out, err=err)


def snapshot_tree(root: str) -> dict[str, tuple[int, int]]:
    """Every path under ``root`` with its size and mtime in nanoseconds."""
    found: dict[str, tuple[int, int]] = {}
    for base, dirs, files in os.walk(root):
        for name in [*dirs, *files]:
            path = os.path.join(base, name)
            info = os.lstat(path)
            found[os.path.relpath(path, root)] = (info.st_size, info.st_mtime_ns)
    return found


def minutes(count: int) -> timedelta:
    return timedelta(minutes=count)
