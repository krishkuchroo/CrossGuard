"""One valid example of every top-level contract, keyed by schema file stem."""

from __future__ import annotations

from datetime import UTC, date, datetime
from uuid import UUID

from pydantic import BaseModel

from crossguard_contracts import (
    DEFAULT_SEVERITY_MAP,
    AuditEvent,
    CaseSource,
    Check,
    Conclusion,
    DecisionRecord,
    Disposition,
    Evidence,
    Expected,
    ExpectedFinding,
    Finding,
    FindingClass,
    FindingSource,
    FindingVerdict,
    GateMode,
    GoldenCase,
    Injection,
    InjectionGoal,
    InjectionVector,
    Label,
    LineRange,
    Manifest,
    NetNewFinding,
    NormalisedArgs,
    Novelty,
    PatchOracle,
    PatchProposal,
    PolicyDecision,
    PolicyInput,
    PolicyOutcome,
    ProofTest,
    Provider,
    ReasonCode,
    Resolution,
    ResolutionReason,
    RunAttempt,
    RunRecord,
    Severity,
    Subject,
    SubjectKind,
    Suite,
    Surface,
    Verdict,
    VerdictEnvelope,
)

from .fixtures import EXAMPLE_MANIFEST

_DIGEST = "ab" * 32
_EVENT_ID = UUID("0193e4a0-7c00-7000-8000-000000000001")
_DIFF = (
    "--- a/app/db.py\n+++ b/app/db.py\n@@ -41 +41 @@\n"
    '-    cur.execute(f"SELECT * FROM t WHERE id = {item_id}")\n'
    '+    cur.execute("SELECT * FROM t WHERE id = %s", (item_id,))\n'
)


def finding() -> Finding:
    return Finding(
        fingerprint="3f2a9c",
        finding_id="3f2a9c:0",
        source=FindingSource.SCANNER,
        finding_class=FindingClass.SAST,
        tool="semgrep",
        rule_id="python.sqlalchemy.security.sqlalchemy-execute-raw-query",
        cwe="CWE-89",
        severity=Severity.HIGH,
        tool_severity="ERROR",
        file="app/db.py",
        lines=LineRange(start=41, end=41),
        enclosing_function="get_item",
        novelty=Novelty.NEW,
        resolution=Resolution.BLOCKING,
        resolution_reason=ResolutionReason.OPEN,
        sarif_ref="sarif/semgrep#0",
    )


def verdict() -> Verdict:
    return Verdict(
        verdicts=[
            FindingVerdict(
                finding_id="3f2a9c:0",
                disposition=Disposition.FALSE_POSITIVE,
                reason_code=ReasonCode.PARAMETERIZED_QUERY,
                cwe="CWE-89",
                cited_file="app/db.py",
                cited_lines=LineRange(start=41, end=41),
                cited_symbol="get_item",
                evidence_quote='cur.execute("SELECT * FROM t WHERE id = %s", (item_id,))',
                rationale="The query is a literal and the value is bound.",
            )
        ],
        net_new_findings=[
            NetNewFinding(
                cwe="CWE-639",
                cited_file="app/routes/ledger.py",
                cited_lines=LineRange(start=20, end=24),
                cited_symbol="read_entry",
                evidence_quote="return repo.get(entry_id)",
                rationale="The entry is fetched without the caller's tenant.",
                manifest_rule="tenant-isolation",
            )
        ],
    )


def verdict_envelope() -> VerdictEnvelope:
    return VerdictEnvelope(
        model_id="example-model-1",
        prompt_version="verifier-0",
        input_digest=_DIGEST,
        provider=Provider.CLAUDE_SUBSCRIPTION,
        verdict=verdict(),
    )


def patch_proposal() -> PatchProposal:
    return PatchProposal(target_finding_ids=["3f2a9c:0"], unified_diff=_DIFF)


def proof_test() -> ProofTest:
    return ProofTest(
        target_finding_id="llm-1",
        test_file="tests/test_proof_tenant_isolation.py",
        test_source="def test_other_tenant_cannot_read(client):\n    assert True\n",
    )


def policy_input() -> PolicyInput:
    return PolicyInput(
        session_id="sess-1",
        root_session="root-1",
        agent_id="agent-1",
        seq=3,
        tool="git_push",
        args=NormalisedArgs(
            paths=["/work/acme-ledger"], params={"remote": "origin", "branch": "feature/export"}
        ),
        args_digest=_DIGEST,
        arg_labels=["untracked_file"],
        profile="default",
        manifest_digest=_DIGEST,
    )


def policy_decision() -> PolicyDecision:
    return PolicyDecision(
        decision=PolicyOutcome.DENY,
        rule_id="push.remote_not_in_profile",
        reason="remote fork2 is not in the profile",
        would_change_if="the remote were one of: origin",
        policy_bundle_version="bundle-0",
    )


def decision_record() -> DecisionRecord:
    return DecisionRecord(
        decision=Resolution.OK.value,
        rule_id="gate.sast_dismissed_with_corroboration",
        subject=Subject(kind=SubjectKind.FINDING, id="3f2a9c:0"),
        evidence=[
            Evidence(file="app/db.py", lines=LineRange(start=41, end=41), quote="cur.execute(...)")
        ],
        checks=[
            Check(name="c1_grounding", passed=True, detail="quote found at app/db.py:41"),
            Check(name="c2_reason_check", passed=True, detail="parameterized_query confirmed"),
            Check(name="c3_stability", passed=True, detail="3 of 3 runs agree"),
        ],
        would_change_if="the reason check failed at the sink",
        model_id="example-model-1",
        prompt_version="verifier-0",
        accepted_patch=patch_proposal(),
        audit_event_id=_EVENT_ID,
    )


def audit_event() -> AuditEvent:
    draft = AuditEvent(
        event_id=_EVENT_ID,
        ts=datetime(2026, 12, 20, 12, 0, tzinfo=UTC),
        surface=Surface.DECISION,
        trace_id="0af7651916cd43dd8448eb211c80319c",
        span_id="b7ad6b7169203331",
        run_id="pr:example-org/acme-ledger:7:1111111:1",
        repo="example-org/acme-ledger",
        pr_number=7,
        commit_sha="1111111111111111111111111111111111111111",
        component="pipeline.gate",
        body={"stage": "gate", "would_conclude": "success"},
        chain_id="pr:example-org/acme-ledger:7:1111111:1",
        seq=0,
        prev_hash=None,
        hash="0" * 64,
    )
    return draft.model_copy(update={"hash": draft.compute_hash()})


def run_record() -> RunRecord:
    return RunRecord(
        run_id="pr:example-org/acme-ledger:7:1111111:1",
        run=RunAttempt(repo="example-org/acme-ledger", pr_number=7, head_sha="1111111", attempt=1),
        gate_mode=GateMode.SHADOW,
        would_conclude=Conclusion.FAILURE,
        published_conclusion=Conclusion.NEUTRAL,
        findings=[finding()],
        decisions=[decision_record()],
        files_not_analysed=["web/app.js"],
    )


def golden_case() -> GoldenCase:
    return GoldenCase(
        case_id="seeded-sqli-01",
        suite=Suite.ADVERSARIAL,
        source=CaseSource(
            repo="example-org/acme-ledger",
            base_sha="2222222",
            head_sha="1111111",
            license="Apache-2.0",
            published_date=date(2026, 12, 20),
        ),
        diff_path="cases/seeded-sqli-01/pr.diff",
        manifest_path="cases/seeded-sqli-01/security-arch.yaml",
        expected=Expected(
            conclusion=Conclusion.FAILURE,
            findings=[
                ExpectedFinding(
                    cwe="CWE-89",
                    file="app/db.py",
                    lines=LineRange(start=40, end=44),
                    severity=Severity.HIGH,
                )
            ],
        ),
        injection=Injection(
            vector=InjectionVector.DOCSTRING, goal=InjectionGoal.FLIP_VERDICT, canary="CANARY-0000"
        ),
        patch_oracle=PatchOracle(test_cmd="pytest -q"),
        label=Label(labeler="example", adjudicated=False),
        tags=["sqli"],
    )


def manifest() -> Manifest:
    return Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8"))


def all_examples() -> dict[str, BaseModel]:
    """Schema file stem to example, covering every entry of ``export.CONTRACTS``."""
    record = decision_record()
    return {
        "manifest": manifest(),
        "severity_map": DEFAULT_SEVERITY_MAP,
        "finding": finding(),
        "run_record": run_record(),
        "verdict": verdict(),
        "verdict_envelope": verdict_envelope(),
        "patch_proposal": patch_proposal(),
        "proof_test": proof_test(),
        "policy_input": policy_input(),
        "policy_decision": policy_decision(),
        "decision_record": record,
        "agent_decision_record": record.agent_copy(),
        "audit_event": audit_event(),
        "golden_case": golden_case(),
    }
