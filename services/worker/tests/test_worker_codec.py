"""Every content kind round-trips through the codec; failures name the kind and nothing else."""

from __future__ import annotations

import pytest

from crossguard_api.github_port import Refusal
from crossguard_contracts import Conclusion, Eligibility, EscalationTrigger
from crossguard_pipeline import (
    ChangedFile,
    CorroboratedNetNew,
    CorroboratedVerdict,
    CorroborationResult,
    CoverageEntry,
    GateResult,
    PatchVerification,
    PullRequestRef,
    ScanResult,
    ServiceAllowlist,
    TriageResult,
    VerifyResult,
)
from crossguard_testkit import examples
from crossguard_worker.codec import ADAPTERS, CodecError, dump, load
from crossguard_worker.context import ContextDescriptor, RefusedReview
from crossguard_worker.messages import REF_KEYS

PR = PullRequestRef(
    repo="example-org/acme-ledger",
    repo_id=5001,
    pr_number=12,
    head_sha="a" * 40,
    base_sha="b" * 40,
    base_ref="main",
    head_repo_id=5001,
    author_id=111,
    installation_id=9001,
    labels=("security", "needs-review"),
    attempt=2,
    body="a description",
)


def samples() -> dict[str, object]:
    finding = examples.finding()
    return {
        "pr": PR,
        "context": ContextDescriptor(
            pr=PR,
            check_run_id=77,
            manifest_ref="c" * 64,
            checkout="0123456789abcdef.0123456789ab",
            trees=("head", "merge_base", "default"),
            merge_base_sha="d" * 40,
            changed_files=(
                ChangedFile("app/db.py", "modified"),
                ChangedFile("app/new_name.py", "renamed", previous_path="app/old_name.py"),
            ),
            commit_message_refs=("e" * 64,),
            commands=(examples.review_command(),),
            allowlist=ServiceAllowlist(
                installation_ids=frozenset({9001}),
                repository_ids=frozenset({5001}),
                user_ids=frozenset({111}),
            ),
        ),
        "eligibility": Eligibility(eligible=True),
        "scan": ScanResult(
            findings=(finding,),
            coverage=(CoverageEntry("app/db.py", ("semgrep",), ("gitleaks",), "a note"),),
            sarif_refs=("sarif/semgrep#0",),
            files_not_analysed=("web/app.js",),
        ),
        "policy": (finding,),
        "triage": TriageResult(
            findings=(finding,),
            suppressed_by_path=("3f2a9c:0",),
            escalated_finding_ids=("3f2a9c:0",),
            triggers=(EscalationTrigger.NEW_SAST_FINDING,),
        ),
        "verify": VerifyResult(
            envelopes=(examples.verdict_envelope(),), obtained=True, not_obtained_reason=None
        ),
        "corroborate": CorroborationResult(
            verdicts=(CorroboratedVerdict(verdict=examples.verdict().verdicts[0]),),
            net_new=(CorroboratedNetNew(finding=finding, manifest_rule="tenant-isolation"),),
            dropped_ungrounded=2,
        ),
        "proofs": (examples.proof_test(),),
        "proposals": (examples.patch_proposal(),),
        "patches": (
            PatchVerification(
                proposal=examples.patch_proposal(),
                accepted=True,
                proof=examples.proof_test(),
                proof_holds=True,
            ),
        ),
        "gate": GateResult(
            findings=(finding,),
            would_conclude=Conclusion.FAILURE,
            published_conclusion=Conclusion.NEUTRAL,
            decisions=(examples.decision_record(),),
        ),
        "record": examples.run_record(),
        "refusal": RefusedReview(PR.run_id, 77, Refusal.TOO_MANY_FILES),
    }


def test_samples_cover_every_kind() -> None:
    assert set(samples()) == set(ADAPTERS)
    assert set(REF_KEYS) - {"trigger"} <= set(ADAPTERS)


@pytest.mark.parametrize("kind", sorted(ADAPTERS))
def test_every_kind_round_trips(kind: str) -> None:
    value = samples()[kind]
    text = dump(kind, value)
    assert load(kind, text) == value
    assert dump(kind, load(kind, text)) == text


def test_an_unknown_kind_is_refused_without_echoing_the_input() -> None:
    with pytest.raises(CodecError) as caught:
        load("nonsense", "secret-input-text")
    assert "secret-input-text" not in str(caught.value)
    with pytest.raises(CodecError):
        dump("nonsense", PR)


def test_bad_json_and_a_wrong_shape_name_the_kind_only() -> None:
    for text in ("secret-input-text {", '{"findings": "secret-input-text"}'):
        with pytest.raises(CodecError) as caught:
            load("scan", text)
        assert "secret-input-text" not in str(caught.value)
        assert "scan" in str(caught.value)
        assert caught.value.__cause__ is None
    # positive control: the same adapter does read a well-formed value
    assert load("scan", dump("scan", ScanResult())) == ScanResult()
