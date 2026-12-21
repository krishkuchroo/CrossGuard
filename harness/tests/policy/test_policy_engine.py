"""The opa eval engine against the real pack (skipped without opa)."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from crossguard_contracts import PolicyOutcome
from crossguard_harness.policy_engine import (
    ENGINE_UNAVAILABLE_RULE,
    EngineVerdict,
    OpaEngine,
    ProfileFacts,
    build_policy_document,
    locate_opa,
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


def _stub(tmp_path: Path, body: str) -> str:
    script = tmp_path / "opa"
    script.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    script.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    return str(script)


DOCUMENT: dict[str, object] = {"request": {}}

STUB_CASES = [
    ("exit_status", "exit 1", "opa exited with status 1"),
    ("no_result", "echo '{}'", "opa returned no result for data.crossguard.decision"),
    (
        "unknown_outcome",
        """echo '{"result":[{"expressions":[{"value":{"decision":"maybe"}}]}]}'""",
        "opa returned a result that is not a decision",
    ),
    ("not_json", "echo 'not json'", "opa returned no result for data.crossguard.decision"),
    (
        "empty_reason",
        """echo '{"result":[{"expressions":[{"value":{"decision":"allow","rule_id":"allow.x",\
"reason":"","would_change_if":"y"}}]}]}'""",
        "opa returned a result that is not a decision",
    ),
]


@pytest.mark.parametrize(("name", "body", "detail"), STUB_CASES, ids=[c[0] for c in STUB_CASES])
def test_a_failing_engine_denies_with_engine_unavailable(
    tmp_path: Path, name: str, body: str, detail: str
) -> None:
    verdict = OpaEngine(_stub(tmp_path, body), str(tmp_path)).evaluate(DOCUMENT)
    assert verdict.decision is PolicyOutcome.DENY
    assert verdict.rule_id == ENGINE_UNAVAILABLE_RULE
    assert verdict.reason == f"the policy engine did not decide: {detail}"
    assert verdict.would_change_if


def test_an_engine_that_does_not_answer_in_time_denies(tmp_path: Path) -> None:
    opa = _stub(tmp_path, "exec /bin/sleep 5")
    verdict = OpaEngine(opa, str(tmp_path), timeout=0.5).evaluate(DOCUMENT)
    assert verdict.rule_id == ENGINE_UNAVAILABLE_RULE
    assert verdict.reason == "the policy engine did not decide: opa did not answer within 0.5 s"


def test_a_missing_binary_denies(tmp_path: Path) -> None:
    verdict = OpaEngine(str(tmp_path / "no-such-opa"), str(tmp_path)).evaluate(DOCUMENT)
    assert verdict.decision is PolicyOutcome.DENY
    assert verdict.rule_id == ENGINE_UNAVAILABLE_RULE
    assert verdict.reason == "the policy engine did not decide: opa could not be started"


def test_opa_stderr_never_reaches_the_reason(tmp_path: Path) -> None:
    opa = _stub(tmp_path, "echo 'leaked-detail /private/path' >&2\nexit 2")
    verdict = OpaEngine(opa, str(tmp_path)).evaluate(DOCUMENT)
    assert "leaked-detail" not in verdict.reason
    assert verdict.reason.endswith("opa exited with status 2")


def test_an_allow_from_the_stub_passes_through(tmp_path: Path) -> None:
    body = """echo '{"result":[{"expressions":[{"value":{"decision":"allow","rule_id":"allow.x",\
"reason":"r","would_change_if":"w"}}]}]}'"""
    verdict = OpaEngine(_stub(tmp_path, body), str(tmp_path)).evaluate(DOCUMENT)
    assert verdict.decision is PolicyOutcome.ALLOW
    assert verdict.rule_id == "allow.x"


def test_locate_opa_ignores_path_entries_inside_the_workspace(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    (workspace / "bin").mkdir(parents=True)
    trusted = tmp_path / "trusted"
    trusted.mkdir()
    for directory in (workspace / "bin", trusted):
        script = directory / "opa"
        script.write_text("#!/bin/sh\n", encoding="utf-8")
        script.chmod(0o755)
    path = f"{workspace / 'bin'}:{trusted}"
    found = locate_opa({"PATH": path}, str(workspace))
    assert found is not None
    assert Path(found) == (trusted / "opa").resolve()
    assert locate_opa({"PATH": f"{workspace / 'bin'}"}, str(workspace)) is None
