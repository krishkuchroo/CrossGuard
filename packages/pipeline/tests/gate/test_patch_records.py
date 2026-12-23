"""What the gate writes on a record for a result of ``stages.verify_patch``.

Every ``PatchVerification`` here was made by the stage itself, on a small
tree with a scripted scan runner and a fake sandbox, and then handed to
``stages.gate``. ``git`` itself runs; no scanner and no container does.
"""

from __future__ import annotations

import ast
import difflib
import json
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from crossguard_contracts import (
    DecisionRecord,
    Eligibility,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    LineRange,
    Manifest,
    Novelty,
    PatchProposal,
    PatchRelease,
    ProofTest,
)
from crossguard_pipeline import (
    TOOL_PINS,
    ChangedFile,
    CorroboratedNetNew,
    CorroborationResult,
    GateResult,
    PatchSandboxRequest,
    PatchSandboxResult,
    PatchVerification,
    PullRequestRef,
    ReviewContext,
    RunAudit,
    RunResult,
    ScanConfig,
    ToolCall,
    TriageResult,
    VerifyResult,
    stages,
)
from crossguard_pipeline.patch_requests import PatchOptions
from crossguard_testkit import FakePatchSandbox, RecordingAuditSink, examples

PATH = "app/users.py"
RULE = "crossguard.python.sql-string-build"
BUILT = """    cur.execute("select * from users where name = '" + name + "'")\n"""
PARAMETERISED = '    cur.execute("select * from users where name = %s", (name,))\n'
HEAD = f"def find_user(cur, name):\n{BUILT}    return cur.fetchall()\n"
FIXED = HEAD.replace(BUILT, PARAMETERISED)
REMOVED = HEAD.replace(BUILT, "    del name\n")
DISABLED = HEAD.replace(BUILT, "    if False:\n    " + BUILT)
BASE = {"app/__init__.py": ""}

LEDGER = "app/ledger.py"
UNPICKLED = "    record = pickle.loads(blob)\n"
LEDGER_HEAD = (
    f"import json\nimport pickle\n\n\ndef read_entry(blob):\n{UNPICKLED}    return record\n"
)
LEDGER_FIXED = LEDGER_HEAD.replace(UNPICKLED, "    record = json.loads(blob)\n")
NET_NEW_ID = "nn1:0"
PROOF = ProofTest(
    target_finding_id=NET_NEW_ID,
    test_file="tests/test_proof_entry.py",
    test_source="def test_x(client):\n    assert client is not None\n",
)
PROOFS = {
    "surfaces": [{"pattern": "tests/**", "surface": "test"}],
    "gate": {"proof": {"fixtures": ["client"]}},
}

ELIGIBLE = Eligibility(eligible=True)
PASSING = PatchSandboxResult(patch_applied=True, default_branch_tests_passed=True)
HOLDS = PatchSandboxResult(
    patch_applied=True,
    default_branch_tests_passed=True,
    proof_failed_before=True,
    proof_passed_after=True,
)


def _scripted(call: ToolCall) -> RunResult:
    """Well-formed output of the pinned version of each tool. Semgrep reports
    the SQL rule on every ``execute`` call whose first argument is not one
    plain string literal; Gitleaks and Bandit report nothing."""
    tool = call.argv[0]
    if call.argv[1:] == ("version",):
        return RunResult(exit_code=0, stdout=TOOL_PINS[tool].encode("ascii") + b"\n")
    targets = [arg for arg in call.argv if arg.startswith("tree/")]
    sarif: dict[str, object] = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {"name": tool, "version": TOOL_PINS[tool], "rules": [{"id": "r"}]}
                },
                "results": [],
                "properties": {"metrics": {**{t: {} for t in targets}, "_totals": {}}},
                "invocations": [{"executionSuccessful": True}],
            }
        ],
    }
    call.outputs["sarif"].write_text(json.dumps(sarif), encoding="utf-8")
    if tool == "semgrep":
        results = [hit for target in targets for hit in _sql_hits(call.cwd, target)]
        report: dict[str, object] = {
            "version": TOOL_PINS[tool],
            "results": results,
            "errors": [],
            "paths": {"scanned": targets},
        }
        call.outputs["json"].write_text(json.dumps(report), encoding="utf-8")
    return RunResult(exit_code=0)


def _sql_hits(cwd: Path, target: str) -> list[dict[str, object]]:
    try:
        module = ast.parse((cwd / target).read_bytes())
    except SyntaxError:
        return []
    hits: list[dict[str, object]] = []
    for node in ast.walk(module):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        if node.func.attr != "execute" or not node.args:
            continue
        first = node.args[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            continue
        hits.append(
            {
                "check_id": RULE,
                "path": target,
                "start": {"line": node.lineno, "col": 1},
                "end": {"line": node.end_lineno or node.lineno},
                "extra": {"metadata": {"cwe": ["CWE-89: SQL injection"]}, "severity": "WARNING"},
            }
        )
    return hits


CONFIG = ScanConfig(runner=_scripted, semgrep_rule_dirs=())


def _write(root: Path, files: Mapping[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _ctx(tmp_path: Path, added: Mapping[str, str], manifest: Manifest) -> ReviewContext:
    zeros = "0" * 40
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    return ReviewContext(
        pr=PullRequestRef(
            repo="example/records",
            repo_id=1,
            pr_number=1,
            head_sha=zeros,
            base_sha=zeros,
            base_ref="main",
            head_repo_id=1,
            author_id=1,
            installation_id=1,
        ),
        manifest=manifest,
        head_dir=_write(tmp_path / "head", {**BASE, **added}),
        merge_base_dir=_write(tmp_path / "base", BASE),
        default_branch_dir=_write(tmp_path / "default", BASE),
        changed_files=tuple(ChangedFile(path=name, status="added") for name in sorted(added)),
        artifact_dir=artifacts,
    )


def _diff(after: str, before: str, path: str) -> str:
    lines = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        f"a/{path}",
        f"b/{path}",
    )
    return "".join(lines)


def _net_new() -> Finding:
    return examples.finding().model_copy(
        update={
            "fingerprint": "nn1",
            "finding_id": NET_NEW_ID,
            "source": FindingSource.LLM,
            "kind": FindingKind.LLM_NET_NEW,
            "tool": "crossguard-llm",
            "rule_id": "CWE-502",
            "cwe": "CWE-502",
            "file": LEDGER,
            "lines": LineRange(start=6, end=6),
            "enclosing_function": "read_entry",
            "resolution": None,
            "resolution_reason": None,
            "sarif_ref": None,
        }
    )


class _Raising(FakePatchSandbox):
    def run(self, request: PatchSandboxRequest) -> PatchSandboxResult:
        self.requests.append(request)
        raise RuntimeError("the sandbox is not there")


@pytest.fixture(autouse=True)
def temp_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "temp-root"
    root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(root))
    return root


class _Run:
    """``verify_patch`` and then ``gate`` for one small pull request."""

    def __init__(
        self,
        tmp_path: Path,
        afters: Sequence[str],
        sandbox: FakePatchSandbox,
        *,
        net_new: bool = False,
        proofs: Sequence[ProofTest] = (),
        manifest: Mapping[str, object] | None = None,
    ) -> None:
        rules = Manifest.model_validate({**(PROOFS if net_new else {}), **(manifest or {})})
        path, head = (LEDGER, LEDGER_HEAD) if net_new else (PATH, HEAD)
        ctx = _ctx(tmp_path, {path: head}, rules)
        scanned = stages.scan(ctx, config=CONFIG).findings
        claims = (CorroboratedNetNew(finding=_net_new()),) if net_new else ()
        findings = scanned + tuple(claim.finding for claim in claims)
        (self.finding,) = [
            f for f in findings if f.finding_class is FindingClass.SAST and f.novelty is Novelty.NEW
        ]
        self.proposals = tuple(
            PatchProposal(
                target_finding_ids=[self.finding.finding_id],
                unified_diff=_diff(after, head, path),
            )
            for after in afters
        )
        self.sandbox = sandbox
        self.patches: tuple[PatchVerification, ...] = stages.verify_patch(
            ctx,
            findings,
            self.proposals,
            tuple(proofs),
            ELIGIBLE,
            sandbox,
            options=PatchOptions(scan=CONFIG),
        )
        self.result: GateResult = stages.gate(
            ctx,
            TriageResult(findings=scanned),
            ELIGIBLE,
            VerifyResult(obtained=True, not_obtained_reason=None),
            CorroborationResult(net_new=claims),
            self.patches,
            audit=RunAudit(ctx, RecordingAuditSink(), component="test"),
        )

    @property
    def record(self) -> DecisionRecord:
        (record,) = [d for d in self.result.decisions if d.subject.id == self.finding.finding_id]
        return record

    def checks(self) -> list[tuple[str, bool]]:
        return [(check.name, check.passed) for check in self.record.checks]


def _no_patch(record: DecisionRecord) -> None:
    assert record.accepted_patch is None
    assert record.suggested_patch is None
    assert record.patch_release is None
    copy = record.agent_copy()
    assert copy.accepted_patch is None and copy.patch_release is None
    assert copy.requires_person is False


def test_a_proof_that_holds_with_an_accepted_patch_is_a_passed_c4_and_the_patch(
    tmp_path: Path,
) -> None:
    run = _Run(tmp_path, [LEDGER_FIXED], FakePatchSandbox(HOLDS), net_new=True, proofs=[PROOF])
    (patch,) = run.patches
    assert patch.accepted is True and patch.proof_holds is True
    assert ("c4", True) in run.checks()
    assert run.record.accepted_patch == run.proposals[0]
    assert run.record.patch_release is PatchRelease.AGENT
    assert run.record.agent_copy().accepted_patch == run.proposals[0]
    assert len(run.sandbox.requests) == 1


def test_a_proof_that_holds_while_the_tests_did_not_pass_is_no_c4_and_no_patch(
    tmp_path: Path,
) -> None:
    seen = PatchSandboxResult(
        patch_applied=True,
        default_branch_tests_passed=False,
        proof_failed_before=True,
        proof_passed_after=True,
    )
    run = _Run(tmp_path, [LEDGER_FIXED], FakePatchSandbox(seen), net_new=True, proofs=[PROOF])
    (patch,) = run.patches
    assert patch.accepted is False and patch.proof == PROOF and patch.proof_holds is False
    assert "c4" not in [name for name, _ in run.checks()]
    _no_patch(run.record)


def test_a_proof_that_did_not_fail_before_is_no_c4_and_no_patch(tmp_path: Path) -> None:
    seen = PatchSandboxResult(
        patch_applied=True,
        default_branch_tests_passed=True,
        proof_failed_before=False,
        proof_passed_after=True,
    )
    run = _Run(tmp_path, [LEDGER_FIXED], FakePatchSandbox(seen), net_new=True, proofs=[PROOF])
    assert "c4" not in [name for name, _ in run.checks()]
    _no_patch(run.record)


def test_a_finding_of_the_model_without_a_proof_gets_a_suggestion_and_no_c4(
    tmp_path: Path,
) -> None:
    run = _Run(tmp_path, [LEDGER_FIXED], FakePatchSandbox(HOLDS), net_new=True)
    assert run.record.suggested_patch == run.proposals[0]
    assert run.record.accepted_patch is None and run.record.patch_release is None
    assert "c4" not in [name for name, _ in run.checks()]
    assert run.record.agent_copy().accepted_patch is None
    assert run.sandbox.requests == []


def test_an_accepted_patch_for_a_scanner_finding_is_on_the_record_without_a_c4(
    tmp_path: Path,
) -> None:
    run = _Run(tmp_path, [FIXED], FakePatchSandbox(PASSING))
    assert run.record.accepted_patch == run.proposals[0]
    assert run.record.patch_release is PatchRelease.AGENT
    assert run.record.suggested_patch is None
    assert "c4" not in [name for name, _ in run.checks()]
    assert run.record.agent_copy().accepted_patch == run.proposals[0]


def test_an_unverified_suggestion_is_on_the_record_and_in_no_agent_copy(tmp_path: Path) -> None:
    run = _Run(tmp_path, [DISABLED], FakePatchSandbox(PASSING))
    (patch,) = run.patches
    assert patch.unverified_suggestion is True and patch.accepted is False
    assert run.record.suggested_patch == run.proposals[0]
    assert run.record.accepted_patch is None and run.record.patch_release is None
    copy = run.record.agent_copy()
    assert copy.accepted_patch is None and copy.patch_release is None
    assert copy.requires_person is False
    assert "suggested_patch" not in copy.model_dump()
    assert run.sandbox.requests == []


def test_a_refused_proposal_is_on_no_record(tmp_path: Path) -> None:
    run = _Run(tmp_path, [REMOVED], FakePatchSandbox(PASSING))
    assert run.patches[0].accepted is False
    _no_patch(run.record)


def test_a_proposal_the_sandbox_port_raised_for_is_on_no_record(tmp_path: Path) -> None:
    run = _Run(tmp_path, [FIXED], _Raising())
    assert [c.detail for c in run.patches[0].checks][-1] == "sandbox-error"
    _no_patch(run.record)


def test_an_accepted_patch_on_an_approval_path_is_for_a_person_only(tmp_path: Path) -> None:
    run = _Run(
        tmp_path,
        [FIXED],
        FakePatchSandbox(PASSING),
        manifest={"human_approval_paths": ["app/users.py"]},
    )
    assert run.patches[0].accepted is True
    assert run.record.accepted_patch == run.proposals[0]
    assert run.record.patch_release is PatchRelease.PERSON_ONLY
    copy = run.record.agent_copy()
    assert copy.requires_person is True
    assert copy.accepted_patch is None


def test_of_two_proposals_for_one_finding_the_accepted_one_is_on_the_record(
    tmp_path: Path,
) -> None:
    run = _Run(tmp_path, [REMOVED, FIXED], FakePatchSandbox(PASSING))
    assert [patch.accepted for patch in run.patches] == [False, True]
    assert run.record.accepted_patch == run.proposals[1]
    assert run.record.suggested_patch is None


def test_an_accepted_patch_wins_over_a_suggestion_for_the_same_finding(tmp_path: Path) -> None:
    run = _Run(tmp_path, [DISABLED, FIXED], FakePatchSandbox(PASSING))
    assert [patch.unverified_suggestion for patch in run.patches] == [True, False]
    assert run.record.accepted_patch == run.proposals[1]
    assert run.record.suggested_patch is None
    assert len(run.sandbox.requests) == 1


def test_a_patch_or_a_proof_changes_no_resolution(tmp_path: Path) -> None:
    with_patch = _Run(tmp_path / "a", [FIXED], FakePatchSandbox(PASSING))
    without = _Run(tmp_path / "b", [], FakePatchSandbox(PASSING))
    assert with_patch.record.decision is without.record.decision
    assert with_patch.record.rule_id == without.record.rule_id
    assert with_patch.result.published_conclusion is without.result.published_conclusion
