"""The one-shot driver: every stage, once, in order, in this process.

``run_review`` takes a ``ReviewContext`` and the four ports, calls the stages
of ``stages.STAGE_ORDER`` and returns the run record. ``crossguard review``
(``review.py``) uses it, with a context built from a webhook file alone or from
a local clone (``local_clone.py``); the service, the worker and the Action
call the same stage functions with contexts of their own.

Every stage does its work; none is a stub (``stages.STUB_STAGES`` is empty):
the Check Run, the eligibility rule, the scan, the manifest checks, triage,
verify, corroborate, the three patch stages, the gate with its decision
records, and the summary. ``verify`` makes its model call through
``ports.llm``, the provider the caller passes, and only for an eligible pull
request with a trigger fired; where that call gives no verdict the gate reads
"no analysis obtained". ``run_review`` builds no provider and names no
fallback: a second provider is asked only when the caller's ``verify_options``
hold one. ``corroborate`` writes the checks that back a verdict: grounding
(``c1``), the reason check of a dismissal (``c2``) and, where a verdict would
change the gate, stability (``c3``). For the last it asks ``ports.llm`` twice
more for each chunk that holds such a verdict, at most
``MAX_STABILITY_CALLS`` calls in a run, and only in an eligible run; an
evaluation driver can ask for more of them through ``CorroborationOptions``
(``stability_when_c2_failed``, ``stability_for_every_dismissal``), inside the
same cap. ``run_review`` hands it the run's eligibility and options built from
``verify_options``, or the caller's ``corroboration_options``. Every call that
gave a valid verdict, of either stage, is an envelope of the run record, in
the order of the calls.

The three patch stages run after ``corroborate`` and only do something in an
eligible run. ``request_proof`` asks ``ports.llm`` for a proof test for each
grounded finding of the model's own, and ``propose_patch`` for a patch for
each finding code confirmed: at most ``MAX_PROOF_CALLS`` and
``MAX_PATCH_CALLS`` findings each, up to three answers a finding.
``request_proof`` runs first and is given nothing of a patch. ``verify_patch``
then holds each proposal to the acceptance checks by code: it starts ``git``
and, through the scan configuration, Gitleaks, Semgrep and Bandit, in this
process, and calls ``ports.sandbox`` at most ``MAX_SANDBOX_RUNS`` times, only
for a proposal that passed every check before it. ``run_review`` hands all
three one ``PatchOptions``. A patch or a proof goes on a decision record and
changes no resolution.

Every stage is recorded as one audit event on the run's chain, and the gate
adds one decision event per new finding and one for the run.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from crossguard_contracts import Conclusion, RunAttempt, RunRecord

from . import stages
from .corroboration.options import CorroborationOptions
from .patch_acceptance.verification import PatchCounts, patch_counts
from .patch_requests.options import PatchOptions
from .patch_requests.run import PatchRequests, ProofRequests, propose_patches, request_proofs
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

    The patch stages, in the same way: ``proof_requests`` and
    ``patch_requests`` are the full results of the two model stages (the
    proofs and the proposals with how many findings were asked about, why a
    finding has no answer, why a proof was dropped, and the retries),
    ``patches`` is what ``verify_patch`` returned, every check of every
    proposal on it, and ``patch_counts`` is ``patch_counts(patches)``. A
    verification's checks reach no decision record, and the contract has no
    place for any of these counts, so they are here. All four are empty for a
    run with ``patch_stages=False``.
    """

    record: RunRecord
    check_run_id: int
    stages_run: tuple[str, ...]
    verified: VerifyResult = field(default_factory=VerifyResult)
    corroborated: CorroborationResult = field(default_factory=CorroborationResult)
    proof_requests: ProofRequests = field(default_factory=ProofRequests)
    patch_requests: PatchRequests = field(default_factory=PatchRequests)
    patches: tuple[PatchVerification, ...] = ()
    patch_counts: PatchCounts = field(default_factory=PatchCounts)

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
    patch_options: PatchOptions | None = None,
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
    ``stability_when_c2_failed`` or ``stability_for_every_dismissal``, which
    change no resolution.

    ``patch_options`` is handed to the three patch stages as it is. ``None``
    is ``PatchOptions(verify=verify_options, scan=scan_config)``: the proof
    and the patch call use the model id, the seed, the clock, the sleep, the
    waiting schedule and the deadline of the verify stage, and the re-scan of
    a patched tree uses the runner of the scan stage. Without a deadline each
    of the two model stages gives itself 25 seconds for all its waiting. In an
    eligible run the two make up to ``MAX_PROOF_CALLS`` and
    ``MAX_PATCH_CALLS`` model calls (a call may be asked for up to three
    times), and ``verify_patch`` starts ``git`` and three scanners for each
    proposal and makes up to ``MAX_SANDBOX_RUNS`` calls of ``ports.sandbox``.
    A call of the sandbox port that raises refuses that one proposal and does
    not end the run. A driver passes options of its own to lower a cap.

    The defaults of all four are the behaviour of every other caller. None
    builds a provider: ``ports.llm`` answers, and a fallback only when
    ``verify_options`` holds one.

    The Check Run summary is given the run's patch verifications beside the
    record, so it can show the source of a proof test the gate counted; the
    record has no field for one.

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
    triaged = stages.triage(
        ctx, scanned.findings + policy_findings, base_secret_files=scanned.base_secret_files
    )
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
    proof_requests, patch_requests = ProofRequests(), PatchRequests()
    if patch_stages:
        findings = triaged.findings + corroborated.net_new_findings
        patching = (
            patch_options
            if patch_options is not None
            else PatchOptions(verify=verify_options, scan=scan_config)
        )
        # request_proofs and propose_patches are what stages.request_proof and
        # stages.propose_patch return the tuples of; here their counts are kept.
        # The proofs are asked for first, and nothing of a patch is handed in.
        proof_requests = request_proofs(
            ctx, findings, corroborated, eligibility, ports.llm, options=patching
        )
        mark("request_proof")
        patch_requests = propose_patches(
            ctx, findings, corroborated, eligibility, ports.llm, options=patching
        )
        mark("propose_patch")
        patches = stages.verify_patch(
            ctx,
            findings,
            patch_requests.proposals,
            proof_requests.proofs,
            eligibility,
            ports.sandbox,
            options=patching,
        )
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
    stages.conclude_check_run(
        handle,
        record,
        ports.github,
        coverage=scanned.coverage,
        proofs=patches,
        not_sent=verified.not_sent,
    )
    mark("conclude_check_run")
    return ReviewOutcome(
        record=record,
        check_run_id=handle.check_run_id,
        stages_run=tuple(done),
        verified=verified,
        corroborated=corroborated,
        proof_requests=proof_requests,
        patch_requests=patch_requests,
        patches=patches,
        patch_counts=patch_counts(patches),
    )
