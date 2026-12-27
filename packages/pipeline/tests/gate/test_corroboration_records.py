"""What a decision record says about the checks of a verdict (R-1, R-6, R-8),
where a ``c4`` line comes from (D-21), and which model a record names.

Every run goes through ``stages.gate`` with checks that carry the
corroboration stage's own details.
"""

from __future__ import annotations

from collections.abc import Sequence

import pytest

from crossguard_contracts import (
    Check,
    Conclusion,
    DecisionRecord,
    Eligibility,
    Finding,
    FindingKind,
    FindingSource,
    IneligibleReason,
    Manifest,
    PatchProposal,
    ProofTest,
    ReasonCode,
    Resolution,
    Severity,
    VerdictEnvelope,
)
from crossguard_pipeline import (
    CorroboratedNetNew,
    CorroboratedVerdict,
    CorroborationResult,
    GateResult,
    GroundingDetail,
    PatchVerification,
    PullRequestRef,
    ReasonDetail,
    ReviewContext,
    StabilityDetail,
    TriageResult,
    VerifyResult,
)
from crossguard_pipeline.stages import gate
from crossguard_testkit import examples
from crossguard_testkit.fixtures import load_webhook

ID = "3f2a9c:0"
NET_NEW_ID = "9d41be:0"
BLOCK_RULE = "tenant-isolation"
MANIFEST = Manifest.model_validate(
    {"rules": [{"id": BLOCK_RULE, "description": "Every query is scoped.", "enforce": "block"}]}
)
ELIGIBLE = Eligibility(eligible=True)
INELIGIBLE = Eligibility(eligible=False, reasons=[IneligibleReason.AUTHOR_NOT_ALLOWLISTED])
SEVERITIES = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]

C1 = Check(name="c1", passed=True)
C2 = Check(name="c2", passed=True)
C3 = Check(name="c3", passed=True)
C1_FAILED = Check(name="c1", passed=False, detail=GroundingDetail.QUOTE_NOT_FOUND.value)
C2_FAILED = Check(name="c2", passed=False, detail=ReasonDetail.CANNOT_CONFIRM.value)
C3_FAILED = Check(name="c3", passed=False, detail=StabilityDetail.RUNS_DISAGREE.value)
OWN_NAMES = {"c1", "c2", "c3"}


def _finding(finding_id: str = ID, **update: object) -> Finding:
    return examples.finding().model_copy(
        update={
            "finding_id": finding_id,
            "resolution": None,
            "resolution_reason": None,
            **update,
        }
    )


def _net_new() -> Finding:
    return _finding(
        NET_NEW_ID,
        kind=FindingKind.LLM_NET_NEW,
        source=FindingSource.LLM,
        tool="crossguard",
        rule_id="llm.net-new.cwe-502",
        cwe="CWE-502",
        manifest_rule=BLOCK_RULE,
    )


def _verdict(
    *checks: Check, reason: ReasonCode = ReasonCode.CONSTANT_INPUT, finding_id: str = ID
) -> CorroboratedVerdict:
    verdict = (
        examples.verdict()
        .verdicts[0]
        .model_copy(update={"finding_id": finding_id, "reason_code": reason})
    )
    return CorroboratedVerdict(verdict=verdict, checks=checks)


def _envelope(model_id: str, *verdicts: CorroboratedVerdict) -> VerdictEnvelope:
    envelope = examples.verdict_envelope()
    inner = envelope.verdict.model_copy(
        update={"verdicts": [v.verdict for v in verdicts], "net_new_findings": []}
    )
    return envelope.model_copy(
        update={"model_id": model_id, "prompt_version": "verifier-1", "verdict": inner}
    )


def _patch(proof_for: str | None, holds: bool | None, accepted: bool = True) -> PatchVerification:
    proof = None
    if proof_for is not None:
        proof = ProofTest(
            target_finding_id=proof_for, test_file="tests/test_proof.py", test_source="assert True"
        )
    diff = "--- a/src/x.py\n+++ b/src/x.py\n@@ -1 +1 @@\n-a\n+b\n"
    return PatchVerification(
        proposal=PatchProposal(target_finding_ids=[ID], unified_diff=diff),
        accepted=accepted,
        proof=proof,
        proof_holds=holds,
    )


def _gate(
    *findings: Finding,
    corroborated: CorroborationResult,
    eligibility: Eligibility = ELIGIBLE,
    envelopes: Sequence[VerdictEnvelope] = (),
    patches: Sequence[PatchVerification] = (),
) -> GateResult:
    ctx = ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()), manifest=MANIFEST
    )
    verified = VerifyResult(envelopes=tuple(envelopes), obtained=True, not_obtained_reason=None)
    return gate(
        ctx, TriageResult(findings=findings), eligibility, verified, corroborated, tuple(patches)
    )


def _decided(
    severity: Severity, *checks: Check, reason: ReasonCode = ReasonCode.CONSTANT_INPUT
) -> tuple[DecisionRecord, Finding, GateResult]:
    corroborated = CorroborationResult(verdicts=(_verdict(*checks, reason=reason),))
    result = _gate(_finding(severity=severity), corroborated=corroborated)
    return result.decisions[0], result.findings[0], result


def _lines(record: DecisionRecord) -> list[tuple[str, bool, str]]:
    return [(check.name, check.passed, check.detail) for check in record.checks]


def _named(record: DecisionRecord, name: str) -> list[Check]:
    return [check for check in record.checks if check.name == name]


# ------------------------------------------------------------------ R-1: what a record names


@pytest.mark.parametrize("severity", SEVERITIES)
def test_an_ungrounded_dismissal_leaves_the_finding_open_and_names_c1_and_c2(
    severity: Severity,
) -> None:
    record, finding, _ = _decided(severity, C1_FAILED, C2)

    assert finding.resolution is not Resolution.OK
    assert record.rule_id in ("gate.sast-low-open", "gate.sast-high-open")
    assert _named(record, "c1") == [C1_FAILED], "the stage's own line, with its own word"
    assert _named(record, "c2") == [C2]
    assert _named(record, "c3") == []
    assert not [check for check in record.checks if check.name.startswith("not-run.")]


OPINION = ("model-opinion.false_positive", False, ReasonCode.CONSTANT_INPUT.value)


@pytest.mark.parametrize(
    ("checks", "missing"),
    [((C1, C2_FAILED), ("c2", False, "cannot-confirm")), ((C1,), ("not-run.c2", False, "absent"))],
    ids=["failed", "not-run"],
)
def test_a_medium_finding_stays_a_warning_without_c2_and_shows_the_models_opinion(
    checks: tuple[Check, ...], missing: tuple[str, bool, str]
) -> None:
    record, finding, _ = _decided(Severity.MEDIUM, *checks, reason=ReasonCode.CONSTANT_INPUT)

    assert record.rule_id == "gate.sast-low-open"
    assert finding.resolution is Resolution.ADVISORY
    assert _lines(record) == [missing, OPINION, ("c1", True, "")]


def test_a_medium_dismissal_with_c1_and_c2_is_dismissed() -> None:
    record, _, _ = _decided(Severity.MEDIUM, C1, C2)
    assert record.rule_id == "gate.dismissed"
    assert _lines(record) == [("c1", True, ""), ("c2", True, "")]


def test_a_low_finding_stays_when_c2_was_run_and_did_not_pass() -> None:
    record, finding, _ = _decided(Severity.LOW, C1, C2_FAILED)

    assert record.rule_id == "gate.sast-low-open"
    assert finding.resolution is Resolution.ADVISORY
    assert _lines(record) == [("c2", False, "cannot-confirm"), OPINION, ("c1", True, "")]


def test_a_low_dismissal_does_not_need_a_c2_that_was_not_run() -> None:
    record, _, _ = _decided(Severity.LOW, C1)
    assert record.rule_id == "gate.dismissed"
    assert _lines(record) == [("c1", True, "")]


@pytest.mark.parametrize("severity", [Severity.HIGH, Severity.CRITICAL])
def test_a_high_dismissal_without_c3_stays_open_and_the_record_says_c3_was_not_run(
    severity: Severity,
) -> None:
    record, finding, _ = _decided(severity, C1, C2)

    assert record.rule_id == "gate.sast-high-open"
    assert finding.resolution is Resolution.BLOCKING
    assert _lines(record) == [("not-run.c3", False, "absent"), ("c1", True, ""), ("c2", True, "")]
    assert _named(record, "c3") == [], "a name of a check is there only when the check was run"


@pytest.mark.parametrize("severity", [Severity.HIGH, Severity.CRITICAL])
def test_a_high_dismissal_with_all_three_passed_is_dismissed_with_three_passed_lines(
    severity: Severity,
) -> None:
    record, finding, result = _decided(severity, C1, C2, C3)

    assert record.rule_id == "gate.dismissed"
    assert finding.resolution is Resolution.OK
    assert _lines(record) == [("c1", True, ""), ("c2", True, ""), ("c3", True, "")]
    assert result.would_conclude is Conclusion.SUCCESS


@pytest.mark.parametrize("severity", SEVERITIES)
def test_a_verdict_with_the_reason_other_has_no_line_named_c2(severity: Severity) -> None:
    record, finding, _ = _decided(severity, C1, reason=ReasonCode.OTHER)

    assert _named(record, "c2") == []
    assert not [check for check in record.checks if check.name == "not-run.c2"]
    assert record.checks[0] == Check(name="reason_code.other", passed=False)
    opinion = Check(name="model-opinion.false_positive", passed=False, detail="other")
    if severity in (Severity.LOW, Severity.MEDIUM):
        assert record.rule_id == "gate.sast-low-open"
        assert finding.resolution is Resolution.ADVISORY
        assert opinion in record.checks
    else:
        assert finding.resolution is Resolution.BLOCKING
        assert opinion not in record.checks


@pytest.mark.parametrize(
    ("checks", "first"),
    [
        ((C1_FAILED, C2, C3), C1_FAILED),
        ((C1, C2_FAILED, C3_FAILED), C2_FAILED),
        ((C1_FAILED, C2_FAILED, C3), C1_FAILED),
        ((C1, C2, C3_FAILED), C3_FAILED),
        ((C1, C2_FAILED), C2_FAILED),
        ((C2, C3), Check(name="not-run.c1", passed=False, detail="absent")),
        ((C1, C3), Check(name="not-run.c2", passed=False, detail="absent")),
        ((C1, C2), Check(name="not-run.c3", passed=False, detail="absent")),
        ((), Check(name="not-run.c1", passed=False, detail="absent")),
    ],
)
def test_the_line_for_a_required_check_that_does_not_count(
    checks: tuple[Check, ...], first: Check
) -> None:
    """R-6: run and failed is the stage's own check with its word. R-8: not
    run is a line of the gate's own under another name."""
    record, finding, result = _decided(Severity.HIGH, *checks)

    assert record.rule_id == "gate.sast-high-open"
    assert finding.resolution is Resolution.BLOCKING
    assert result.would_conclude is Conclusion.FAILURE
    assert record.checks[0] == first
    ran = {check.name for check in record.checks} & OWN_NAMES
    assert ran == {check.name for check in checks}
    assert "failed" not in [check.detail for check in record.checks]
    for check in record.checks:
        if check.detail == "absent":
            assert check.name.startswith("not-run.") and not check.passed


def test_the_row_the_resolution_and_the_conclusion_are_those_of_every_combination() -> None:
    """A high dismissal is ok exactly when all three checks were run and passed,
    and is left to a person exactly when only c2 was run and failed."""
    passed, failed = (C1, C2, C3), (C1_FAILED, C2_FAILED, C3_FAILED)
    for mask in range(27):
        states = [(mask // 3**place) % 3 for place in range(3)]
        checks: list[Check] = []
        for place, state in enumerate(states):
            if state:
                checks.append(passed[place] if state == 1 else failed[place])
        record, finding, result = _decided(Severity.HIGH, *checks)
        dismissed, for_a_person = states == [1, 1, 1], states == [1, 2, 1]
        assert (record.rule_id == "gate.dismissed") is dismissed, states
        assert (finding.resolution is Resolution.OK) is dismissed
        assert (result.would_conclude is Conclusion.SUCCESS) is dismissed
        assert (record.rule_id == "gate.sast-high-called-false") is for_a_person, states
        assert (finding.resolution is Resolution.NEEDS_PERSON) is for_a_person
        assert (result.would_conclude is Conclusion.ACTION_REQUIRED) is for_a_person
        if not dismissed and not for_a_person:
            assert record.rule_id == "gate.sast-high-open"
            assert finding.resolution is Resolution.BLOCKING
            assert result.would_conclude is Conclusion.FAILURE


@pytest.mark.parametrize(
    ("checks", "reason", "first"),
    [
        ((C1, C2_FAILED, C3), ReasonCode.CONSTANT_INPUT, ("c2", False, "cannot-confirm")),
        ((C1, C3), ReasonCode.OTHER, ("reason_code.other", False, "")),
    ],
    ids=["c2-failed", "other"],
)
def test_the_record_of_a_finding_left_to_a_person(
    checks: tuple[Check, ...], reason: ReasonCode, first: tuple[str, bool, str]
) -> None:
    record, finding, result = _decided(Severity.HIGH, *checks, reason=reason)

    assert record.rule_id == "gate.sast-high-called-false"
    assert finding.resolution is record.decision is Resolution.NEEDS_PERSON
    opinion = ("model-opinion.false_positive", False, reason.value)
    assert _lines(record)[:2] == [first, opinion]
    assert _named(record, "c1") == [C1] and _named(record, "c3") == [C3]
    assert "an approver approved it" in record.would_change_if
    assert result.would_conclude is Conclusion.ACTION_REQUIRED


def test_the_stages_own_detail_is_on_the_record_and_on_the_stage_result() -> None:
    corroborated = CorroborationResult(verdicts=(_verdict(C1_FAILED, C2),), dropped_ungrounded=1)
    result = _gate(_finding(), corroborated=corroborated)

    assert corroborated.verdicts[0].checks[0].detail == "quote-not-found"
    assert _named(result.decisions[0], "c1")[0].detail == "quote-not-found"


def test_an_ineligible_run_records_verdict_ineligible_and_none_of_the_checks() -> None:
    for checks in ((C1, C2, C3), (C1_FAILED, C2), ()):
        corroborated = CorroborationResult(verdicts=(_verdict(*checks),))
        result = _gate(_finding(), corroborated=corroborated, eligibility=INELIGIBLE)

        assert _lines(result.decisions[0]) == [("verdict.ineligible", False, "")]
        assert result.findings[0].resolution is Resolution.BLOCKING


# ------------------------------------------------------------------ net-new findings


def _claim(*checks: Check) -> CorroborationResult:
    return CorroborationResult(
        net_new=(CorroboratedNetNew(finding=_net_new(), checks=checks, manifest_rule=BLOCK_RULE),)
    )


@pytest.mark.parametrize(
    ("checks", "row", "lines"),
    [
        (
            (C1, C3),
            "gate.net-new-blocking",
            [("c1", True, ""), ("c3", True, ""), ("cited-rule.enforce-block", True, "")],
        ),
        (
            (C1,),
            "gate.net-new-unconfirmed",
            [
                ("not-run.c3", False, "absent"),
                ("c1", True, ""),
                ("cited-rule.enforce-block", True, ""),
            ],
        ),
        (
            (C1, C3_FAILED),
            "gate.net-new-advisory",
            [
                ("c3", False, "runs-disagree"),
                ("c1", True, ""),
                ("cited-rule.enforce-block", True, ""),
            ],
        ),
        (
            (C1, Check(name="c3", passed=False, detail="prose-not-removed")),
            "gate.net-new-advisory",
            [
                ("c3", False, "prose-not-removed"),
                ("c1", True, ""),
                ("cited-rule.enforce-block", True, ""),
            ],
        ),
        (
            (),
            "gate.net-new-advisory",
            [
                ("not-run.c1", False, "absent"),
                ("not-run.c3", False, "absent"),
                ("cited-rule.enforce-block", True, ""),
            ],
        ),
    ],
)
def test_a_net_new_findings_record_tells_not_run_from_failed(
    checks: tuple[Check, ...], row: str, lines: list[tuple[str, bool, str]]
) -> None:
    result = _gate(corroborated=_claim(*checks))

    record = result.decisions[0]
    assert record.rule_id == row
    assert _lines(record) == lines
    blocking = row == "gate.net-new-blocking"
    assert (result.findings[0].resolution is Resolution.BLOCKING) is blocking
    person = row == "gate.net-new-unconfirmed"
    assert (result.findings[0].resolution is Resolution.NEEDS_PERSON) is person


# ------------------------------------------------------------------ C4 (D-21)


def test_a_c4_line_comes_only_from_a_proof_that_holds_and_never_from_the_stage() -> None:
    corroborated = CorroborationResult(verdicts=(_verdict(C1, C2, C3),))
    names = {check.name for entry in corroborated.verdicts for check in entry.checks}
    assert "c4" not in names

    def c4(*patches: PatchVerification) -> list[Check]:
        result = _gate(_finding(), corroborated=corroborated, patches=patches)
        assert result.decisions[0].rule_id == "gate.dismissed"
        return _named(result.decisions[0], "c4")

    assert c4() == [], "every check of the stage passed and no proof was handed"
    assert c4(_patch(None, None)) == []
    assert c4(_patch(ID, False)) == []
    assert c4(_patch(ID, None)) == []
    assert c4(_patch("another:0", True)) == []
    assert c4(_patch(ID, True)) == [Check(name="c4", passed=True)]
    assert c4(_patch(ID, True, accepted=False)) == [Check(name="c4", passed=True)], (
        "the gate goes by the proof, as the code does today"
    )


def test_a_proof_adds_c4_to_an_open_finding_and_changes_no_resolution() -> None:
    corroborated = CorroborationResult(verdicts=(_verdict(C1_FAILED, C2),))
    plain = _gate(_finding(), corroborated=corroborated)
    proven = _gate(_finding(), corroborated=corroborated, patches=[_patch(ID, True)])

    assert _lines(proven.decisions[0]) == [*_lines(plain.decisions[0]), ("c4", True, "")]
    assert proven.findings[0].resolution is plain.findings[0].resolution is Resolution.BLOCKING
    assert proven.would_conclude is plain.would_conclude


# ------------------------------------------------------------------ which model a record names


def test_a_net_new_record_names_a_model_only_when_every_call_of_the_run_used_it() -> None:
    first = _envelope("model-a")
    same, other = _envelope("model-a"), _envelope("model-b")

    def named(*stability: VerdictEnvelope) -> tuple[str | None, str | None]:
        corroborated = _claim(C1, C3)
        corroborated = CorroborationResult(
            net_new=corroborated.net_new, stability_envelopes=tuple(stability)
        )
        record = _gate(corroborated=corroborated, envelopes=[first]).decisions[0]
        assert record.rule_id == "gate.net-new-blocking"
        return record.model_id, record.prompt_version

    assert named() == ("model-a", "verifier-1")
    assert named(same, same) == ("model-a", "verifier-1")
    assert named(same, other) == (None, None)
    assert named(other, other) == (None, None)


def test_a_dismissals_record_names_the_first_call_that_gave_the_verdict() -> None:
    entry = _verdict(C1, C2, C3)
    first = _envelope("model-a", entry)
    stability = (_envelope("model-b", entry), _envelope("model-c", entry))
    corroborated = CorroborationResult(verdicts=(entry,), stability_envelopes=stability)

    record = _gate(_finding(), corroborated=corroborated, envelopes=[first]).decisions[0]

    assert record.rule_id == "gate.dismissed"
    assert (record.model_id, record.prompt_version) == ("model-a", "verifier-1")
