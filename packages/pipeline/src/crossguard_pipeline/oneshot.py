"""The one-shot driver: every stage, once, in order, in this process.

``run_review`` takes a ``ReviewContext`` and the four ports, calls the stages
of ``stages.STAGE_ORDER`` and returns the run record. ``crossguard review``
(``review.py``) uses it, with a context built from a webhook file alone or from
a local clone (``local_clone.py``); the service, the worker and the Action
call the same stage functions with contexts of their own.

The stages in ``stages.REAL_STAGES`` do their work: the Check Run, the
eligibility rule, the scan, the manifest checks, triage, verify, corroborate,
the gate with its decision records, and the summary. ``verify`` makes its model call through
``ports.llm``, the provider the caller passes, and only for an eligible pull
request with a trigger fired; where that call gives no verdict the gate reads
"no analysis obtained". ``run_review`` builds no provider and names no
fallback: a second provider is asked only when the caller's ``verify_options``
hold one. ``corroborate`` writes the checks that back a verdict: grounding
(``c1``), the reason check of a dismissal (``c2``) and, where a verdict would
change the gate, stability (``c3``). For the last it asks ``ports.llm`` twice
more for each chunk that holds such a verdict, at most
``MAX_STABILITY_CALLS`` calls in a run, and only in an eligible run.
``run_review`` hands it the run's eligibility and options built from
``verify_options``, or the caller's ``corroboration_options``. Every call that
gave a valid verdict, of either stage, is an envelope of the run record, in
the order of the calls.
The stages in ``stages.STUB_STAGES`` (``request_proof``, ``propose_patch``,
``verify_patch``) return empty results of the right type, so no patch is run.

Every stage is recorded as one audit event on the run's chain, and the gate
adds one decision event per new finding and one for the run.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from crossguard_contracts import Conclusion, RunAttempt, RunRecord

from . import stages
from .corroboration.options import CorroborationOptions
from .ports import AuditSinkPort, LedgerHeadSource, Ports
from .run_audit import RunAudit
from .scanning.model import ScanConfig
from .types import (
    CorroborationResult,
    DroppedCount,
    PatchVerification,
    ReviewContext,
    VerifyResult,
)
from .verifier.options import VerifyOptions

COMPONENT = "pipeline.oneshot"


@dataclass(frozen=True)
class ReviewOutcome:
    """The run record and what the run record has no field for.

    ``verified`` is the result of the verify stage as it was: its counters
    (answers asked for again, waits on a provider error, dropped verdicts and
    dropped findings of the model's own) and ``not_sent``, which names what was
    not shown to a model and why. None of these is on ``RunRecord``.

    ``corroborated`` is the result of the corroborate stage as it was, in the
    same way. Its counts are here because the contract has no place for them,
    and the four a driver reads are also properties of the outcome:
    ``stability_not_completed``, ``stability_skipped_by_cap``,
    ``dropped_net_new`` and ``merged_net_new``.
    """

    record: RunRecord
    check_run_id: int
    stages_run: tuple[str, ...]
    verified: VerifyResult = field(default_factory=VerifyResult)
    corroborated: CorroborationResult = field(default_factory=CorroborationResult)

    @property
    def conclusion(self) -> Conclusion:
        return self.record.published_conclusion

    @property
    def stability_not_completed(self) -> int:
        """Stability checks that were started and got no valid answer from a
        run, or whose first call's input could not be rebuilt."""
        return self.corroborated.stability_not_completed

    @property
    def stability_skipped_by_cap(self) -> int:
        """Stability checks that were not started because the cap on calls was reached."""
        return self.corroborated.stability_skipped_by_cap

    @property
    def dropped_net_new(self) -> tuple[DroppedCount, ...]:
        """The model's own findings that failed grounding, by reason."""
        return self.corroborated.dropped_net_new

    @property
    def merged_net_new(self) -> int:
        """The model's own findings that repeated an earlier one."""
        return self.corroborated.merged_net_new


def _ledger_head(sink: AuditSinkPort) -> str | None:
    """The head of the audit ledger, when the run's sink can say it.

    This run's chain is not in it yet: a chain joins the ledger when it is finished.
    """
    return sink.ledger_head() if isinstance(sink, LedgerHeadSource) else None


def run_review(
    ctx: ReviewContext,
    ports: Ports,
    *,
    scan_config: ScanConfig | None = None,
    verify_options: VerifyOptions | None = None,
    patch_stages: bool = True,
    corroboration_options: CorroborationOptions | None = None,
) -> ReviewOutcome:
    """Run every stage of spec 5.4 once and return the run record.

    ``scan_config`` is handed to the scan stage as it is. A test passes one
    whose runner replays recorded tool output, so no scanner has to be
    installed; ``None`` is the scan stage's own default.

    ``verify_options`` is handed to the verify stage as it is: the model id,
    the seed, the deadline, the clock and the sleep, the waiting schedule and
    an optional fallback provider. ``None`` is the stage's own defaults, which
    wait on a limited provider for at most ``DEFAULT_RUN_BUDGET_S`` in all. An
    evaluation driver passes its own, for example one with an empty schedule,
    so that a run ends at the first limit.

    ``patch_stages=False`` leaves out ``request_proof``, ``propose_patch`` and
    ``verify_patch``: they are not called and not recorded, no model call is
    made for a proof or a patch, and the gate gets no patch. An evaluation
    driver that measures the verdict path alone passes it. Every finding is
    resolved as in a run with the three stages, because a patch or a proof
    changes no resolution.

    ``corroboration_options`` is handed to the corroborate stage as it is.
    ``None`` is ``CorroborationOptions(verify=verify_options)``, so the
    stability runs use the seed, the model id, the clock, the sleep, the
    waiting schedule, the deadline and the author-text setting of the first
    call. The stage is also handed the run's eligibility, so an ineligible run
    makes no call there. In an eligible run it may make up to
    ``MAX_STABILITY_CALLS`` more model calls, fewer when the options say so.
    Only an evaluation driver passes options of its own, for example with
    ``stability_when_c2_failed``, which changes no resolution.

    The defaults of all three are the behaviour of every other caller. None
    builds a provider: ``ports.llm`` answers, and a fallback only when
    ``verify_options`` holds one.

    The run record's ``verdict_envelopes`` are the verify stage's envelopes
    followed by the stability calls' envelopes, in the order of the calls.
    ``analysis_obtained`` is what the verify stage said, whatever the
    stability runs did.

    The gate is called with its default ``name_not_sent``, as the worker calls
    it, so the two drivers record and publish the same for the same input.
    ``ReviewOutcome.verified.not_sent`` holds each thing that was not sent.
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
    verified = stages.verify(ctx, triaged, eligibility, ports.llm, options=verify_options)
    mark("verify")
    options = (
        corroboration_options
        if corroboration_options is not None
        else CorroborationOptions(verify=verify_options)
    )
    corroborated = stages.corroborate(
        ctx, triaged, verified, ports.llm, eligibility=eligibility, options=options
    )
    mark("corroborate")
    patches: tuple[PatchVerification, ...] = ()
    if patch_stages:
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
        verdict_envelopes=[*verified.envelopes, *corroborated.stability_envelopes],
        ungrounded_count=corroborated.dropped_ungrounded,
        findings=list(result.findings),
        decisions=list(result.decisions),
        files_not_analysed=list(scanned.files_not_analysed),
        ledger_head=_ledger_head(ports.audit),
    )
    stages.conclude_check_run(handle, record, ports.github, coverage=scanned.coverage)
    mark("conclude_check_run")
    return ReviewOutcome(
        record=record,
        check_run_id=handle.check_run_id,
        stages_run=tuple(done),
        verified=verified,
        corroborated=corroborated,
    )
