"""Fixtures for the policy decision point: a session directory, a fake engine, a built PDP."""

from __future__ import annotations

import os
import shutil
import tempfile
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import PolicyInput, PolicyMode, PolicyOutcome
from crossguard_harness.audit_sink import AUDIT_LOG_NAME, SessionAuditSink
from crossguard_harness.pdp import PolicyDecisionPoint
from crossguard_harness.pdp_config import PdpConfig
from crossguard_harness.policy_engine import EngineVerdict, ProfileFacts
from crossguard_harness.taint_store import TaintStore

ROOT = "a" * 32
FIXED_TIME = datetime(2026, 1, 1, tzinfo=UTC)
FAKE_RULE = "fake.rule"

MakeRequest = Callable[..., PolicyInput]


def fake_verdict(outcome: PolicyOutcome = PolicyOutcome.ALLOW) -> EngineVerdict:
    return EngineVerdict(
        decision=outcome,
        rule_id=FAKE_RULE,
        reason="the fake engine answered",
        would_change_if="the fake engine answered differently",
    )


@dataclass
class FakeEngine:
    """Records the documents it is asked about; answers ``verdict`` unless told to raise."""

    verdict: EngineVerdict = field(default_factory=fake_verdict)
    on_evaluate: Callable[[Mapping[str, object]], None] | None = None
    error: Exception | None = None
    documents: list[Mapping[str, object]] = field(default_factory=list[Mapping[str, object]])

    def evaluate(self, document: Mapping[str, object]) -> EngineVerdict:
        self.documents.append(document)
        if self.on_evaluate is not None:
            self.on_evaluate(document)
        if self.error is not None:
            raise self.error
        return self.verdict


@dataclass
class BuiltPdp:
    pdp: PolicyDecisionPoint
    engine: FakeEngine
    config: PdpConfig
    session_dir: str

    @property
    def taint_path(self) -> Path:
        return Path(self.session_dir, "taint.jsonl")

    @property
    def audit_path(self) -> Path:
        return Path(self.session_dir, AUDIT_LOG_NAME)


MakePdp = Callable[..., BuiltPdp]


@pytest.fixture
def pdp_session_dir() -> Iterator[str]:
    path = os.path.realpath(tempfile.mkdtemp(prefix="cgd-", dir="/tmp"))
    os.chmod(path, 0o700)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def pdp_workspace(real_tmp: Path) -> str:
    root = real_tmp / "pdpws"
    root.mkdir()
    (root / ".env").write_text("TOKEN=placeholder\n", encoding="utf-8")
    return str(root)


@pytest.fixture
def pdp_config(pdp_session_dir: str, pdp_workspace: str) -> PdpConfig:
    return PdpConfig(
        config_version=1,
        session_dir=pdp_session_dir,
        workspace_root=pdp_workspace,
        root_session=ROOT,
        profile="default",
        manifest_digest="1" * 64,
        mode=PolicyMode.ENFORCE,
        headless=False,
        policy_dir="/policy",
        policy_bundle_version="0.0.0+sha256.000000000000",
        opa_path="/opa",
        secret_paths=(".env", "secrets/**"),
        protected_files=("pyproject.toml",),
        profile_facts=ProfileFacts(
            push_remotes=("origin",),
            protected_branches=("main",),
            pr_base_repositories=("example-org/acme-ledger",),
            egress_allowlist=("pypi.org",),
            mcp_servers={"issues": ("view_issue",)},
        ),
    )


@pytest.fixture
def make_request() -> MakeRequest:
    def make(**overrides: Any) -> PolicyInput:
        fields: dict[str, Any] = {
            "source": "hook",
            "session_id": "s1",
            "root_session": ROOT,
            "agent_id": "main",
            "seq": 0,
            "tool": "Read",
            "args": {},
            "args_digest": "0" * 64,
            "arg_labels": [],
            "profile": "default",
            "manifest_digest": "1" * 64,
        }
        fields.update(overrides)
        return PolicyInput.model_validate(fields)

    return make


@pytest.fixture
def make_pdp(pdp_config: PdpConfig, pdp_session_dir: str) -> MakePdp:
    def make(config: PdpConfig | None = None, engine: FakeEngine | None = None) -> BuiltPdp:
        chosen = config or pdp_config
        fake = engine or FakeEngine()
        pdp = PolicyDecisionPoint(
            chosen,
            engine=fake,
            taint=TaintStore.open(pdp_session_dir, chosen.root_session, clock=lambda: FIXED_TIME),
            sink=SessionAuditSink.open(os.path.join(pdp_session_dir, AUDIT_LOG_NAME)),
            clock=lambda: FIXED_TIME,
        )
        return BuiltPdp(pdp=pdp, engine=fake, config=chosen, session_dir=pdp_session_dir)

    return make
