"""The worker and the one-shot command hand every stage the same, so that they cannot drift apart.

Both put a review together from the same stages, each in its own code: ``ReviewActivities`` for
Temporal and ``run_review`` for everything else. Here both run with every stage replaced by one
that notes what it is given and answers a prepared result. The notes have to be equal, by the
name of each argument and by its value. An argument that only one of the two passes fails the
test, also when it has a default.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

import pytest

from crossguard_api.ports import PortsFactory
from crossguard_audit import LedgerAuditSink, MemoryChainStore
from crossguard_contracts import AnalysisNotObtainedReason, Conclusion, EscalationTrigger
from crossguard_pipeline import (
    CorroboratedNetNew,
    CorroboratedVerdict,
    CorroborationResult,
    CoverageEntry,
    GateResult,
    PatchVerification,
    Ports,
    ReviewContext,
    ScanResult,
    TriageResult,
    VerifyResult,
    oneshot,
    run_review,
    stages,
)
from crossguard_pipeline.patch_requests.run import PatchRequests, ProofRequests
from crossguard_pipeline.types import NotSent, NotSentReason
from crossguard_testkit import examples
from crossguard_worker.messages import REVIEW_ORDER
from crossguard_worker.testing import run_by_hand, seeded_review

NOT_COMPARED: Final = {
    "github": "each driver has a client of its own",
    "llm": "each driver has a provider of its own, wrapped for its telemetry in the worker",
    "sandbox": "as llm",
    "audit": "the worker's gate has a sink that knows a second try",
    "handle": "the id of the Check Run, which each driver makes itself",
    "config": "the worker's scan runner writes spans",
    "options": "for evaluations; the worker runs with the defaults, as run_review does for None",
}
"""Arguments that differ on purpose, with the reason."""

Handed = dict[str, dict[str, object]]
"""Stage name to the arguments it was given, by name."""


def prepared() -> dict[str, Any]:
    """What each stage answers. No two values that end up in one place are equal."""
    finding, envelope = examples.finding(), examples.verdict_envelope()
    proposal, proof = examples.patch_proposal(), examples.proof_test()
    return {
        "check_eligibility": examples.run_record().eligibility,
        "scan": ScanResult(
            findings=(finding,),
            coverage=(CoverageEntry("app/db.py", ("semgrep",), ("gitleaks",), "a note"),),
            sarif_refs=("sarif/semgrep#0",),
            files_not_analysed=("web/app.js",),
            base_secret_files=("app/old.py",),
        ),
        "manifest_checks": (finding,),
        "triage": TriageResult(findings=(finding,), triggers=(EscalationTrigger.NEW_SAST_FINDING,)),
        "verify": VerifyResult(
            envelopes=(envelope.model_copy(update={"model_id": "first-call"}),),
            obtained=False,
            not_obtained_reason=AnalysisNotObtainedReason.PROVIDER_FAILED,
            not_sent=(
                NotSent(None, NotSentReason.REMOVED_LINES, "app/db.py"),
                NotSent(None, NotSentReason.CLAIM_WITHOUT_LINES, "app/gone.py"),
            ),
        ),
        "corroborate": CorroborationResult(
            verdicts=(CorroboratedVerdict(verdict=examples.verdict().verdicts[0]),),
            net_new=(CorroboratedNetNew(finding=finding, manifest_rule="tenant-isolation"),),
            dropped_ungrounded=2,
            stability_envelopes=(envelope.model_copy(update={"model_id": "asked-again"}),),
        ),
        "request_proof": (proof,),
        "propose_patch": (proposal,),
        "verify_patch": (
            PatchVerification(proposal=proposal, accepted=True, proof=proof, proof_holds=True),
        ),
        "gate": GateResult(
            findings=(finding,),
            would_conclude=Conclusion.FAILURE,
            published_conclusion=Conclusion.FAILURE,
            decisions=(examples.decision_record(),),
        ),
        "conclude_check_run": None,
    }


def noting(handed: Handed, name: str, like: Callable[..., object], answer: object) -> Any:
    signature = inspect.signature(like)

    def stage(*args: object, **kwargs: object) -> object:
        assert name not in handed, f"{name} ran twice"
        handed[name] = dict(signature.bind(*args, **kwargs).arguments)
        return answer

    return stage


def by_the_worker(tmp_path: Path) -> Handed:
    handed: Handed = {}
    with pytest.MonkeyPatch.context() as patch:
        for name, answer in prepared().items():
            patch.setattr(stages, name, noting(handed, name, getattr(stages, name), answer))
        run_by_hand(seeded_review(tmp_path, marker="marker-51c0de"))
    return handed


def by_the_oneshot_command(tmp_path: Path, ctx: ReviewContext) -> Handed:
    handed: Handed = {}
    answers = prepared()
    with pytest.MonkeyPatch.context() as patch:
        for name, answer in answers.items():
            patch.setattr(stages, name, noting(handed, name, getattr(stages, name), answer))
        # run_review calls these two past ``stages``, to keep their counts
        for name, target, answer in (
            ("request_proof", "request_proofs", ProofRequests(proofs=answers["request_proof"])),
            ("propose_patch", "propose_patches", PatchRequests(proposals=answers["propose_patch"])),
        ):
            patch.setattr(oneshot, target, noting(handed, name, getattr(oneshot, target), answer))
        ports = PortsFactory()
        run_review(
            ctx,
            Ports(
                github=seeded_review(tmp_path, marker="marker-51c0de").github,
                llm=ports.llm(),
                sandbox=ports.sandbox(),
                audit=LedgerAuditSink(MemoryChainStore()),
            ),
        )
    return handed


def test_both_drivers_hand_every_stage_the_same(tmp_path: Path) -> None:
    worker = by_the_worker(tmp_path / "worker")
    ctx = worker["scan"]["ctx"]
    assert isinstance(ctx, ReviewContext)
    command = by_the_oneshot_command(tmp_path / "command", ctx)

    # every stage ran in both, so nothing below compares an empty note
    ran = [name for name in REVIEW_ORDER if name not in ("prepare", "conclude")]
    assert list(worker) == list(command) == [*ran, "conclude_check_run"]
    for name in worker:
        ours, theirs = (
            {key: value for key, value in handed[name].items() if key not in NOT_COMPARED}
            for handed in (worker, command)
        )
        assert set(ours) == set(theirs), f"{name} is not given the same arguments"
        for key, value in theirs.items():
            assert ours[key] == value, f"{name} is given another {key}"
