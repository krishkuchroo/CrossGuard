"""The one-shot driver: every stage, once, in order, in this process.

Used by ``crossguard review``. The Temporal driver and the eval runner will call
the same stage functions and emit the same audit events.
"""

from __future__ import annotations

from dataclasses import dataclass

from crossguard_contracts import Conclusion, RunAttempt, RunRecord

from . import stages
from .ports import AuditSinkPort, LedgerHeadSource, Ports
from .run_audit import RunAudit
from .scanning.model import ScanConfig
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


def _ledger_head(sink: AuditSinkPort) -> str | None:
    """The head of the audit ledger, when the run's sink can say it.

    This run's chain is not in it yet: a chain joins the ledger when it is finished.
    """
    return sink.ledger_head() if isinstance(sink, LedgerHeadSource) else None


def run_review(
    ctx: ReviewContext, ports: Ports, *, scan_config: ScanConfig | None = None
) -> ReviewOutcome:
    """Run every stage of spec 5.4 once and return the run record.

    ``scan_config`` is handed to the scan stage as it is. A test passes one
    whose runner replays recorded tool output, so no scanner has to be
    installed; ``None`` is the scan stage's own default.
    """
    audit = RunAudit(ctx, ports.audit, component=COMPONENT)
    done: list[str] = []

    def mark(name: str) -> None:
        audit.stage(name)
        done.append(name)

    handle = stages.create_check_run(ctx.pr, ports.github)
    mark("create_check_run")
    eligibility = stages.check_eligibility(ctx, ports.github)
    mark("check_eligibility")
    scanned = stages.scan(ctx, config=scan_config)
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
    result = stages.gate(ctx, triaged, eligibility, verified, corroborated, patches, audit=audit)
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
        ledger_head=_ledger_head(ports.audit),
    )
    stages.conclude_check_run(handle, record, ports.github, coverage=scanned.coverage)
    mark("conclude_check_run")
    return ReviewOutcome(record=record, check_run_id=handle.check_run_id, stages_run=tuple(done))
