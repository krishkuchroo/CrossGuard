"""The one-shot driver: every stage, once, in order, in this process.

Used by ``crossguard review``. The Temporal driver and the eval runner will call
the same stage functions and emit the same audit events.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from pydantic import JsonValue

from crossguard_contracts import (
    AuditEvent,
    AuditEventDraft,
    Conclusion,
    GateMode,
    RunAttempt,
    RunRecord,
    Surface,
)

from . import stages
from .ports import AuditSinkPort, Ports
from .types import ReviewContext

COMPONENT = "pipeline.oneshot"


@dataclass(frozen=True)
class ReviewOutcome:
    record: RunRecord
    check_run_id: int
    stages_run: tuple[str, ...]

    @property
    def conclusion(self) -> Conclusion:
        return self.record.published_conclusion


class _RunAudit:
    """Describes this run's events. The sink numbers, hashes and stores them."""

    def __init__(self, ctx: ReviewContext, sink: AuditSinkPort) -> None:
        self._ctx = ctx
        self._sink = sink
        self._trace_id = uuid4().hex

    def emit(self, surface: Surface, body: dict[str, JsonValue]) -> AuditEvent:
        pr = self._ctx.pr
        return self._sink.emit(
            AuditEventDraft(
                ts=datetime.now(UTC),
                surface=surface,
                trace_id=self._trace_id,
                span_id=uuid4().hex[:16],
                run_id=pr.run_id,
                repo=pr.repo,
                pr_number=pr.pr_number,
                commit_sha=pr.head_sha,
                component=COMPONENT,
                body=body,
                chain_id=pr.run_id,
            )
        )

    def stage(self, name: str) -> None:
        self.emit(Surface.OPERATIONAL, {"stage": name, "status": "completed"})


def run_review(ctx: ReviewContext, ports: Ports) -> ReviewOutcome:
    """Run every stage of spec 5.4 once and return the run record."""
    audit = _RunAudit(ctx, ports.audit)
    done: list[str] = []

    def mark(name: str) -> None:
        audit.stage(name)
        done.append(name)

    handle = stages.create_check_run(ctx.pr, ports.github)
    mark("create_check_run")
    eligibility = stages.check_eligibility(ctx, ports.github)
    mark("check_eligibility")
    scanned = stages.scan(ctx)
    mark("scan")
    policy_findings = stages.manifest_checks(ctx)
    mark("manifest_checks")
    triaged = stages.triage(ctx, scanned.findings + policy_findings)
    mark("triage")
    verified = stages.verify(ctx, triaged, eligibility, ports.llm)
    mark("verify")
    corroborated = stages.corroborate(ctx, triaged, verified, ports.llm)
    mark("corroborate")
    findings = triaged.findings + corroborated.net_new_findings
    proofs = stages.request_proof(ctx, findings, corroborated, eligibility, ports.llm)
    mark("request_proof")
    proposals = stages.propose_patch(ctx, findings, corroborated, eligibility, ports.llm)
    mark("propose_patch")
    patches = stages.verify_patch(ctx, findings, proposals, proofs, eligibility, ports.sandbox)
    mark("verify_patch")
    result = stages.gate(ctx, triaged, eligibility, verified, corroborated, patches)
    audit.emit(
        Surface.DECISION,
        {
            "stage": "gate",
            "would_conclude": result.would_conclude.value,
            "published_conclusion": result.published_conclusion.value,
            "shadow": ctx.gate_mode is GateMode.SHADOW,
        },
    )
    done.append("gate")

    record = RunRecord(
        run_id=ctx.pr.run_id,
        run=RunAttempt(
            repo=ctx.pr.repo,
            pr_number=ctx.pr.pr_number,
            head_sha=ctx.pr.head_sha,
            attempt=ctx.pr.attempt,
        ),
        gate_mode=ctx.gate_mode,
        would_conclude=result.would_conclude,
        published_conclusion=result.published_conclusion,
        eligibility=eligibility,
        triggers_fired=list(triaged.triggers),
        analysis_obtained=verified.obtained,
        analysis_not_obtained_reason=verified.not_obtained_reason,
        verdict_envelopes=list(verified.envelopes),
        ungrounded_count=corroborated.dropped_ungrounded,
        findings=list(result.findings),
        decisions=list(result.decisions),
        files_not_analysed=list(scanned.files_not_analysed),
        ledger_head=None,
    )
    stages.conclude_check_run(handle, record, ports.github)
    mark("conclude_check_run")
    return ReviewOutcome(record=record, check_run_id=handle.check_run_id, stages_run=tuple(done))
