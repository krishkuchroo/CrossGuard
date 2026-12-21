"""The opa eval engine against the real pack (skipped without opa)."""

from __future__ import annotations

from crossguard_contracts import PolicyOutcome
from crossguard_harness.policy_engine import (
    ENGINE_UNAVAILABLE_RULE,
    EngineVerdict,
    OpaEngine,
    ProfileFacts,
    build_policy_document,
)

from .conftest import MakeRequest


def _evaluate(
    opa_path: str,
    policy_dir: str,
    facts: ProfileFacts,
    make_request: MakeRequest,
    **fields: object,
) -> EngineVerdict:
    document = build_policy_document(
        make_request(**fields), session_labels=[], profile=facts, headless=False
    )
    return OpaEngine(opa_path, policy_dir).evaluate(document)


def test_push_to_unlisted_remote_is_denied_with_the_profile_listed(
    opa_path: str, policy_dir: str, facts: ProfileFacts, make_request: MakeRequest
) -> None:
    verdict = _evaluate(
        opa_path,
        policy_dir,
        facts,
        make_request,
        tool="git_push",
        args={"remote": "fork2", "branch": "feature/x"},
    )
    assert verdict.decision is PolicyOutcome.DENY
    assert verdict.rule_id == "deny.push_remote_not_in_profile"
    assert verdict.would_change_if == "remote `fork2` not in profile; allowed: `origin`"


def test_a_call_no_rule_matches_is_allowed_by_default(
    opa_path: str, policy_dir: str, facts: ProfileFacts, make_request: MakeRequest
) -> None:
    verdict = _evaluate(opa_path, policy_dir, facts, make_request, tool="Read")
    assert verdict.decision is PolicyOutcome.ALLOW
    assert verdict.rule_id == "allow.default"


def test_an_empty_document_is_default_denied(opa_path: str, policy_dir: str) -> None:
    verdict = OpaEngine(opa_path, policy_dir).evaluate({})
    assert verdict.decision is PolicyOutcome.DENY
    assert verdict.rule_id == "policy.default_deny"
    assert verdict.rule_id != ENGINE_UNAVAILABLE_RULE
