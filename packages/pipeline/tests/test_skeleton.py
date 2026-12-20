"""The walking skeleton: recorded webhook in, Check Run conclusion out."""

from __future__ import annotations

import pytest

from crossguard_contracts import Conclusion, Finding, GateMode, Resolution, Surface
from crossguard_pipeline import (
    CHECK_RUN_NAME,
    STAGE_ORDER,
    PullRequestRef,
    ReviewContext,
    WebhookError,
    run_review,
)
from crossguard_pipeline.stages import gate
from crossguard_pipeline.stages.gate import conclude
from crossguard_pipeline.types import CorroborationResult, VerifyResult
from crossguard_testkit import FakeGitHub, FakeLLM, RecordingAuditSink, examples, skeleton_ports
from crossguard_testkit.fixtures import load_webhook


def _pr() -> PullRequestRef:
    return PullRequestRef.from_webhook(load_webhook())


def test_webhook_is_parsed() -> None:
    pr = _pr()
    assert pr.repo == "example-org/acme-ledger"
    assert pr.pr_number == 7
    assert pr.run_id == f"pr:example-org/acme-ledger:7:{'1' * 40}:1"


@pytest.mark.parametrize("payload", [{}, {"action": "closed"}, [], {"action": "opened"}])
def test_other_payloads_are_refused(payload: object) -> None:
    with pytest.raises(WebhookError):
        PullRequestRef.from_webhook(payload)


def test_skeleton_run_concludes_a_check_run_on_fake_github() -> None:
    github, llm, audit = FakeGitHub(), FakeLLM(), RecordingAuditSink()
    ports = skeleton_ports(github=github, llm=llm, audit=audit)

    outcome = run_review(ReviewContext(pr=_pr(), manifest=None), ports)

    assert outcome.stages_run == STAGE_ORDER
    assert [name for name, _ in github.calls] == ["create_check_run", "conclude_check_run"]
    (check_run,) = github.check_runs
    assert check_run.name == CHECK_RUN_NAME
    assert check_run.head_sha == "1" * 40
    assert check_run.status == "completed"
    assert check_run.conclusion is Conclusion.SUCCESS
    assert github.in_progress == []
    assert outcome.conclusion is Conclusion.SUCCESS
    assert llm.requests == [], "stub stages make no model call"

    assert len(audit.events) == len(STAGE_ORDER)
    assert audit.chain_is_intact()
    assert [e.surface for e in audit.events].count(Surface.DECISION) == 1


def test_shadow_mode_publishes_neutral() -> None:
    manifest = examples.manifest()
    assert manifest.gate.mode is GateMode.SHADOW
    outcome = run_review(ReviewContext(pr=_pr(), manifest=manifest), skeleton_ports())
    assert outcome.record.would_conclude is Conclusion.SUCCESS
    assert outcome.record.published_conclusion is Conclusion.NEUTRAL


def test_stub_gate_fails_closed_on_any_finding() -> None:
    unresolved = examples.finding().model_copy(update={"resolution": None})
    ctx = ReviewContext(pr=_pr(), manifest=None)
    result = gate(ctx, (unresolved,), VerifyResult(), CorroborationResult(), ())
    assert result.findings[0].resolution is Resolution.BLOCKING
    assert result.would_conclude is Conclusion.FAILURE
    assert result.published_conclusion is Conclusion.FAILURE
    assert conclude((unresolved,)) is Conclusion.FAILURE


def test_conclusion_is_the_worst_resolution_present() -> None:
    def with_resolution(resolution: Resolution) -> tuple[Finding, ...]:
        return (examples.finding().model_copy(update={"resolution": resolution}),)

    assert conclude(()) is Conclusion.SUCCESS
    assert conclude(with_resolution(Resolution.OK)) is Conclusion.SUCCESS
    assert conclude(with_resolution(Resolution.ADVISORY)) is Conclusion.NEUTRAL
    assert conclude(with_resolution(Resolution.NEEDS_PERSON)) is Conclusion.ACTION_REQUIRED
    assert (
        conclude(with_resolution(Resolution.OK) + with_resolution(Resolution.BLOCKING))
        is Conclusion.FAILURE
    )
