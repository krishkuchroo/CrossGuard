"""One confirmed SQL finding and its proposal through ``stages.verify_patch``.

The scanners are a scripted runner behind ``ScanConfig.runner`` and the
sandbox is ``FakePatchSandbox``: no scanner and no container runs. ``git``
itself runs, in a workspace of the stage. Every call of the stage goes
through ``_stage``, which compares the temporary root before and after.
"""

from __future__ import annotations

import ast
import difflib
import hashlib
import inspect
import json
import os
import tempfile
from pathlib import Path

import pytest
from pydantic import TypeAdapter

from crossguard_contracts import (
    Eligibility,
    Finding,
    FindingClass,
    IneligibleReason,
    Manifest,
    Novelty,
    PatchProposal,
)
from crossguard_pipeline import (
    STAGE_ORDER,
    TOOL_PINS,
    ChangedFile,
    PatchSandboxResult,
    PatchVerification,
    PullRequestRef,
    ReviewContext,
    RunResult,
    ScanConfig,
    ToolCall,
    stages,
)
from crossguard_pipeline.patch_acceptance import PatchCheck, verify_proposals
from crossguard_pipeline.patch_requests import PatchOptions
from crossguard_pipeline.stages import REAL_STAGES, STUB_STAGES, verify_patch
from crossguard_testkit import FakePatchSandbox

PATH = "app/users.py"
RULE = "crossguard.python.sql-string-build"
BUILT = """    cur.execute("select * from users where name = '" + name + "'")\n"""
HEAD = (
    "def find_user(cur, name):\n"
    f"{BUILT}"
    "    return cur.fetchall()\n"
    "\n"
    "\n"
    "def count_users(cur):\n"
    '    cur.execute("select count(*) from users")\n'
    "    return cur.fetchone()\n"
)
PARAMETERISED = '    cur.execute("select * from users where name = %s", (name,))\n'
FIXED = HEAD.replace(BUILT, PARAMETERISED)
OTHER = {"app/__init__.py": "", "app/other.py": "VALUE = 1\n"}
ELIGIBLE = Eligibility(eligible=True)
INELIGIBLE = Eligibility(eligible=False, reasons=[IneligibleReason.AUTHOR_NOT_ALLOWLISTED])
PASSING = PatchSandboxResult(patch_applied=True, default_branch_tests_passed=True)
ORDER = [
    "patch.target",
    "patch.shape",
    "patch.applies",
    "patch.place",
    "patch.added-lines",
    "patch.manifest",
    "patch.rescan",
    "patch.original-finding",
    "patch.protection",
    "patch.sandbox",
]


class Scripted:
    """Well-formed output of the pinned version of each tool. Semgrep reports
    the SQL rule on every ``execute`` call of a target whose first argument is
    not one plain string literal; Gitleaks and Bandit report nothing."""

    def __init__(self) -> None:
        self.tools: list[str] = []

    def __call__(self, call: ToolCall) -> RunResult:
        tool = call.argv[0]
        self.tools.append(tool)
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


def _options(runner: Scripted | None = None) -> PatchOptions:
    return PatchOptions(scan=ScanConfig(runner=runner or Scripted(), semgrep_rule_dirs=()))


def _write(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _ctx(tmp_path: Path) -> ReviewContext:
    zeros = "0" * 40
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(exist_ok=True)
    return ReviewContext(
        pr=PullRequestRef(
            repo="example/tracer",
            repo_id=1,
            pr_number=1,
            head_sha=zeros,
            base_sha=zeros,
            base_ref="main",
            head_repo_id=1,
            author_id=1,
            installation_id=1,
        ),
        manifest=Manifest(),
        head_dir=_write(tmp_path / "head", OTHER | {PATH: HEAD}),
        merge_base_dir=_write(tmp_path / "base", OTHER),
        default_branch_dir=_write(tmp_path / "default", OTHER),
        changed_files=(ChangedFile(path=PATH, status="added"),),
        artifact_dir=artifacts,
    )


def _scan(ctx: ReviewContext) -> tuple[Finding, ...]:
    return stages.scan(ctx, config=_options().scan).findings


def _target(findings: tuple[Finding, ...]) -> Finding:
    (finding,) = [
        f for f in findings if f.finding_class is FindingClass.SAST and f.novelty is Novelty.NEW
    ]
    return finding


def _diff(after: str, before: str = HEAD, path: str = PATH) -> str:
    lines = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        f"a/{path}",
        f"b/{path}",
    )
    return "".join(lines)


def _proposal(finding: Finding, after: str = FIXED) -> PatchProposal:
    return PatchProposal(target_finding_ids=[finding.finding_id], unified_diff=_diff(after))


def _digests(ctx: ReviewContext) -> dict[str, tuple[str, int]]:
    found: dict[str, tuple[str, int]] = {}
    for root in (ctx.head_dir, ctx.merge_base_dir, ctx.default_branch_dir):
        assert root is not None
        for path in sorted(root.rglob("*")):
            if path.is_file():
                found[str(path)] = (
                    hashlib.sha256(path.read_bytes()).hexdigest(),
                    path.stat().st_mode,
                )
    return found


@pytest.fixture(autouse=True)
def temp_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Where the stage and the scan make their temporary directories."""
    root = tmp_path / "temp-root"
    root.mkdir()
    monkeypatch.setenv("TMPDIR", str(root))
    monkeypatch.setattr(tempfile, "tempdir", str(root))
    return root


def _stage(
    ctx: ReviewContext,
    findings: tuple[Finding, ...],
    proposals: tuple[PatchProposal, ...],
    sandbox: FakePatchSandbox,
    *,
    eligibility: Eligibility = ELIGIBLE,
    options: PatchOptions | None = None,
) -> tuple[PatchVerification, ...]:
    """One call of the stage. Nothing of its own is left in the temporary
    root, and the three checkouts hold the same bytes afterwards."""
    root = tempfile.gettempdir()
    listed, held = sorted(os.listdir(root)), _digests(ctx)
    result = verify_patch(
        ctx, findings, proposals, (), eligibility, sandbox, options=options or _options()
    )
    assert sorted(os.listdir(root)) == listed
    assert _digests(ctx) == held
    return result


def _recorded_directories(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """Every temporary directory made from now on, in order."""
    made: list[Path] = []
    real = tempfile.mkdtemp

    def recording(
        suffix: str | None = None, prefix: str | None = None, dir: str | None = None
    ) -> str:
        path = real(suffix=suffix, prefix=prefix, dir=dir)
        made.append(Path(path))
        return path

    monkeypatch.setattr(tempfile, "mkdtemp", recording)
    return made


def _lines(patch: PatchVerification) -> list[tuple[str, bool, str]]:
    return [(check.name, check.passed, check.detail) for check in patch.checks]


def test_the_stage_keeps_its_six_positional_parameters_and_gets_one_keyword() -> None:
    parameters = inspect.signature(verify_patch).parameters
    assert list(parameters) == [
        "ctx",
        "findings",
        "proposals",
        "proofs",
        "eligibility",
        "sandbox",
        "options",
    ]
    assert parameters["options"].default is None
    assert parameters["options"].kind is inspect.Parameter.KEYWORD_ONLY
    positional = [name for name in parameters if name != "options"]
    assert all(
        parameters[name].kind is inspect.Parameter.POSITIONAL_OR_KEYWORD for name in positional
    )
    assert list(inspect.signature(verify_proposals).parameters) == list(parameters)


def test_the_tracer_proposal_is_accepted_after_ten_passed_checks_in_order(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    proposal = _proposal(_target(findings))
    sandbox = FakePatchSandbox(PASSING)

    (patch,) = _stage(ctx, findings, (proposal,), sandbox)

    assert patch.proposal == proposal
    assert patch.accepted is True
    assert patch.unverified_suggestion is False
    assert patch.proof is None
    assert patch.proof_holds is None
    assert [check.name for check in patch.checks] == ORDER
    assert [name.value for name in PatchCheck] == ORDER
    assert all(check.passed for check in patch.checks)
    assert _lines(patch)[7] == ("patch.original-finding", True, "parameterized_query")


def test_the_sandbox_gets_one_request_with_the_checkouts_the_proposal_and_the_finding(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    finding = _target(findings)
    proposal = _proposal(finding)
    sandbox = FakePatchSandbox(PASSING)

    _stage(ctx, findings, (proposal,), sandbox)

    (request,) = sandbox.requests
    assert request.head_dir == ctx.head_dir
    assert request.default_branch_dir == ctx.default_branch_dir
    assert request.proposal == proposal
    assert request.targets == (finding,)
    assert request.proof is None


def test_a_patch_the_sandbox_did_not_apply_is_not_accepted(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    sandbox = FakePatchSandbox()

    (patch,) = _stage(ctx, findings, (_proposal(_target(findings)),), sandbox)

    assert patch.accepted is False
    assert patch.unverified_suggestion is False
    assert [check.name for check in patch.checks] == ORDER
    assert [check.passed for check in patch.checks] == [True] * 9 + [False]
    assert _lines(patch)[-1] == ("patch.sandbox", False, "not-applied")
    assert len(sandbox.requests) == 1


def test_a_patch_whose_tests_did_not_pass_in_the_sandbox_is_not_accepted(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    result = PatchSandboxResult(patch_applied=True, default_branch_tests_passed=False)
    sandbox = FakePatchSandbox(result)

    (patch,) = _stage(ctx, findings, (_proposal(_target(findings)),), sandbox)

    assert patch.accepted is False
    assert patch.unverified_suggestion is False
    assert [check.passed for check in patch.checks] == [True] * 9 + [False]
    assert _lines(patch)[-1] == ("patch.sandbox", False, "tests-not-passed")


def test_a_patch_that_removes_the_call_never_reaches_the_sandbox(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    proposal = _proposal(_target(findings), HEAD.replace(BUILT, "    del name\n"))
    sandbox = FakePatchSandbox(PASSING)

    (patch,) = _stage(ctx, findings, (proposal,), sandbox)

    assert patch.accepted is False
    assert patch.unverified_suggestion is False
    assert [check.name for check in patch.checks] == ORDER[:8]
    assert [check.passed for check in patch.checks] == [True] * 7 + [False]
    assert _lines(patch)[-1] == ("patch.original-finding", False, "sink-gone")
    assert sandbox.requests == []


def test_an_ineligible_run_returns_nothing_and_touches_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    proposal = _proposal(_target(findings))
    runner = Scripted()
    sandbox = FakePatchSandbox(PASSING)
    made = _recorded_directories(monkeypatch)

    result = _stage(
        ctx, findings, (proposal,), sandbox, eligibility=INELIGIBLE, options=_options(runner)
    )

    assert result == ()
    assert sandbox.requests == []
    assert made == []
    assert runner.tools == []


def test_no_proposal_is_an_empty_result_and_no_call_of_anything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    runner = Scripted()
    sandbox = FakePatchSandbox(PASSING)
    made = _recorded_directories(monkeypatch)

    assert _stage(ctx, findings, (), sandbox, options=_options(runner)) == ()
    assert sandbox.requests == []
    assert made == []
    assert runner.tools == []


def test_the_stage_makes_a_workspace_of_its_own_and_removes_it(
    tmp_path: Path, temp_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    made = _recorded_directories(monkeypatch)

    _stage(ctx, findings, (_proposal(_target(findings)),), FakePatchSandbox(PASSING))

    assert made, "the stage applied the patch in a workspace"
    assert all(temp_root.resolve() in path.resolve().parents for path in made)
    assert not any(path.exists() for path in made)


def test_the_workspace_is_gone_before_the_sandbox_is_called(
    tmp_path: Path, temp_root: Path
) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    before = sorted(os.listdir(temp_root))
    seen: list[list[str]] = []

    class Looking(FakePatchSandbox):
        def run(self, request: object) -> PatchSandboxResult:
            seen.append(sorted(os.listdir(temp_root)))
            return PASSING

    (patch,) = _stage(ctx, findings, (_proposal(_target(findings)),), Looking())

    assert patch.accepted is True
    assert seen == [before]


def test_equal_arguments_give_equal_results_that_can_be_stored(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    finding = _target(findings)
    proposals = (
        _proposal(finding),
        _proposal(finding, HEAD.replace(BUILT, "    del name\n")),
    )

    first = _stage(ctx, findings, proposals, FakePatchSandbox(PASSING))
    second = _stage(ctx, findings, proposals, FakePatchSandbox(PASSING))

    assert first == second
    assert [patch.accepted for patch in first] == [True, False]
    adapter = TypeAdapter(tuple[PatchVerification, ...])
    assert adapter.validate_json(adapter.dump_json(first)) == first


def test_the_stage_function_returns_what_verify_proposals_returns(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    proposals = (_proposal(_target(findings)),)

    staged = _stage(ctx, findings, proposals, FakePatchSandbox(PASSING))
    direct = verify_proposals(
        ctx, findings, proposals, (), ELIGIBLE, FakePatchSandbox(PASSING), options=_options()
    )

    assert staged == direct


def test_every_stage_is_real_and_none_is_a_stub() -> None:
    assert REAL_STAGES == STAGE_ORDER
    assert STUB_STAGES == ()
