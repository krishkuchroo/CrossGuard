"""The walking skeleton: recorded webhook in, Check Run conclusion out."""

from __future__ import annotations

import pytest

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Conclusion,
    Eligibility,
    Finding,
    FindingKind,
    GateMode,
    IneligibleReason,
    Novelty,
    Resolution,
    Surface,
)
from crossguard_pipeline import (
    CHECK_RUN_NAME,
    REAL_STAGES,
    STAGE_ORDER,
    EntryPoint,
    PullRequestLocator,
    PullRequestRef,
    ReviewContext,
    WebhookError,
    run_review,
)
from crossguard_pipeline.stages import STUB_STAGES, gate
from crossguard_pipeline.stages.gate import conclude
from crossguard_pipeline.types import CorroborationResult, TriageResult, VerifyResult
from crossguard_testkit import FakeGitHub, FakeLLM, RecordingAuditSink, examples, skeleton_ports
from crossguard_testkit.fixtures import load_webhook


def _pr() -> PullRequestRef:
    return PullRequestRef.from_pull_request_event(load_webhook())


def test_webhook_is_parsed() -> None:
    pr = _pr()
    assert pr.repo == "example-org/acme-ledger"
    assert pr.pr_number == 7
    assert pr.run_id == f"pr:example-org/acme-ledger:7:{'1' * 40}:1"


@pytest.mark.parametrize("payload", [{}, {"action": "closed"}, [], {"action": "opened"}])
def test_other_payloads_are_refused(payload: object) -> None:
    with pytest.raises(WebhookError):
        PullRequestRef.from_pull_request_event(payload)


def test_real_stages() -> None:
    assert REAL_STAGES == (
        "create_check_run",
        "check_eligibility",
        "scan",
        "manifest_checks",
        "triage",
        "verify",
        "corroborate",
        "gate",
        "conclude_check_run",
    )
    assert set(REAL_STAGES) <= set(STAGE_ORDER)
    assert STUB_STAGES == (
        "request_proof",
        "propose_patch",
        "verify_patch",
    )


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
    assert check_run.conclusion is Conclusion.FAILURE, "no manifest is a blocking finding"
    assert check_run.summary is not None
    assert check_run.summary.startswith("## Why this result\n- Conclusion: `failure`\n")
    assert "- Decided by row `gate.manifest-missing`, findings: 1" in check_run.summary
    assert github.in_progress == []
    assert outcome.conclusion is Conclusion.FAILURE
    assert llm.requests == [], "no trigger fired, so no model call is made"

    assert len(audit.events) == 13, "one per stage, and one decision each for finding and run"
    assert audit.chain_is_intact()
    assert [e.seq for e in audit.events] == list(range(13))
    assert audit.head(outcome.record.run_id) == audit.events[-1].hash

    record = outcome.record
    assert [f.kind for f in record.findings] == [FindingKind.MANIFEST_MISSING]
    assert record.eligibility.reasons == [
        IneligibleReason.INSTALLATION_NOT_ALLOWLISTED,
        IneligibleReason.REPOSITORY_NOT_ALLOWLISTED,
        IneligibleReason.AUTHOR_NOT_ALLOWLISTED,
    ]
    assert record.triggers_fired == []
    assert not record.analysis_obtained
    assert record.analysis_not_obtained_reason is AnalysisNotObtainedReason.NOT_CALLED_FOR
    assert STAGE_ORDER.index("request_proof") < STAGE_ORDER.index("propose_patch")
    assert [e.surface for e in audit.events].count(Surface.DECISION) == 2
    assert record.ledger_head is None, "the in-memory sink keeps no ledger"


def test_shadow_mode_publishes_neutral() -> None:
    manifest = examples.manifest()
    assert manifest.gate.mode is GateMode.SHADOW
    outcome = run_review(ReviewContext(pr=_pr(), manifest=manifest), skeleton_ports())
    assert outcome.record.would_conclude is Conclusion.SUCCESS
    assert outcome.record.published_conclusion is Conclusion.NEUTRAL


def test_gate_without_an_audit_helper_still_returns_records() -> None:
    unresolved = examples.finding().model_copy(
        update={"resolution": None, "resolution_reason": None}
    )
    ctx = ReviewContext(pr=_pr(), manifest=None)
    result = gate(
        ctx,
        TriageResult(findings=(unresolved,)),
        Eligibility(eligible=False, reasons=[IneligibleReason.NOT_EVALUATED]),
        VerifyResult(),
        CorroborationResult(),
        (),
    )
    assert result.findings[0].resolution is Resolution.BLOCKING
    assert result.would_conclude is Conclusion.FAILURE
    assert result.published_conclusion is Conclusion.FAILURE
    assert len(result.decisions) == 2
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
    old = examples.finding().model_copy(
        update={
            "novelty": Novelty.PRE_EXISTING,
            "resolution": None,
            "resolution_reason": None,
        }
    )
    assert conclude((old,)) is Conclusion.SUCCESS, "a pre-existing finding has no say"


def test_other_entry_points_resolve_through_the_github_port() -> None:
    payload = {
        "action": "rerequested",
        "check_run": {"head_sha": "1" * 40, "pull_requests": [{"number": 7}]},
        "repository": {"id": 5001, "full_name": "example-org/acme-ledger"},
        "installation": {"id": 9001},
    }
    locator = PullRequestLocator.from_check_run_event(payload)
    assert locator.entry is EntryPoint.CHECK_RUN_REREQUESTED
    github = FakeGitHub()
    github.add_pull_request(_pr())
    pr = github.pull_request(locator, attempt=2)
    assert (pr.pr_number, pr.attempt, pr.entry) == (7, 2, EntryPoint.CHECK_RUN_REREQUESTED)

    reconciled = PullRequestLocator.for_reconciler(
        repo="example-org/acme-ledger", repo_id=5001, pr_number=7, installation_id=9001
    )
    assert github.pull_request(reconciled).entry is EntryPoint.RECONCILER
    with pytest.raises(WebhookError):
        PullRequestLocator.from_check_run_event({"action": "created"})
