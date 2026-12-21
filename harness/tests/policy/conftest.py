"""Fixtures for the policy tests: the opa binary (skipped when absent), the pack and requests."""

from __future__ import annotations

import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import PolicyInput
from crossguard_harness.policy_engine import ProfileFacts

MakeRequest = Callable[..., PolicyInput]


@pytest.fixture
def opa_path() -> str:
    found = shutil.which("opa")
    if found is None:
        pytest.skip("opa binary not on PATH; install OPA 1.x to run the policy tests")
    return found


@pytest.fixture
def policy_dir() -> str:
    return str(Path(__file__).resolve().parents[3] / "policy")


@pytest.fixture
def make_request() -> MakeRequest:
    def make(**overrides: Any) -> PolicyInput:
        fields: dict[str, Any] = {
            "source": "hook",
            "session_id": "s1",
            "root_session": "r" * 32,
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
def facts() -> ProfileFacts:
    return ProfileFacts(
        push_remotes=("origin",),
        protected_branches=("main",),
        pr_base_repositories=("example-org/acme-ledger",),
        egress_allowlist=("pypi.org",),
        mcp_servers={"issues": ("view_issue",)},
    )
