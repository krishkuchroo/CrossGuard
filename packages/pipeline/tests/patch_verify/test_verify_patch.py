"""``stages.verify_patch`` in full: every check's refusal, route findings and
findings of the model's own, proofs, the cap, a sandbox port that raises, and
the counts.

The scanners are a scripted runner behind ``ScanConfig.runner`` and the
sandbox is a fake: no scanner and no container runs. ``git`` itself runs, in a
workspace of the stage. Every call of the stage goes through ``_stage``, which
compares the temporary root before and after and holds every result to the
properties of ``_hold``.
"""

from __future__ import annotations

import ast
import dataclasses
import difflib
import json
import logging
import os
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import cast

import pytest
from pydantic import TypeAdapter

from crossguard_contracts import (
    Check,
    Eligibility,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    LineRange,
    Manifest,
    Novelty,
    PatchProposal,
    ProofTest,
    ReasonCode,
)
from crossguard_pipeline import (
    TOOL_PINS,
    ChangedFile,
    DroppedCount,
    PatchSandboxRequest,
    PatchSandboxResult,
    PatchVerification,
    PullRequestRef,
    ReviewContext,
    RunResult,
    ScanConfig,
    ToolCall,
    stages,
)
from crossguard_pipeline.patch_acceptance import (
    CHECK_ORDER,
    NO_FAILED_CHECK,
    NO_KNOWN_CHECK,
    NO_KNOWN_DETAIL,
    PatchCounts,
    PatchDetail,
    check_place,
    patch_counts,
    verification,
)
from crossguard_pipeline.patch_requests import MAX_SANDBOX_RUNS, PatchOptions, proof_refusal
from crossguard_pipeline.stages import verify_patch
from crossguard_testkit import FakePatchSandbox, examples

Tree = dict[str, str]

PATH = "app/users.py"
SQL_RULE = "crossguard.python.sql-string-build"
OWN_RULE = "repository.own-rule"
BUILT = """    cur.execute("select * from users where name = '" + name + "'")\n"""
PARAMETERISED = '    cur.execute("select * from users where name = %s", (name,))\n'
SMALL = f"def find_user(cur, name):\n{BUILT}    return cur.fetchall()\n"
HEAD = (
    SMALL + "\n\n"
    "def count_users(cur):\n"
    '    cur.execute("select count(*) from users")\n'
    "    return cur.fetchone()\n"
    "\n\n"
    "def label(value):\n"
    "    text = str(value)\n"
    "    return text\n"
)
FIXED = HEAD.replace(BUILT, PARAMETERISED)
REMOVED = HEAD.replace(BUILT, "    del name\n")
OTHER: Tree = {"app/__init__.py": "", "app/other.py": "VALUE = 1\n"}

LEDGER = "app/ledger.py"
DRAWN = "    record = str(random.random())\n"
LEDGER_HEAD = f"import random\nimport secrets\n\n\ndef new_entry(blob):\n{DRAWN}    return record\n"
LEDGER_FIXED = LEDGER_HEAD.replace(DRAWN, "    record = secrets.token_hex(32)\n")
NET_NEW_ID = "nn1:0"
PROOF_PATH = "tests/test_proof_entry.py"
PROOF_SOURCE = "def test_x(client):\n    assert client is not None\n"
PROOFS = Manifest.model_validate(
    {
        "surfaces": [{"pattern": "tests/**", "surface": "test"}],
        "gate": {"proof": {"fixtures": ["client"]}},
    }
)

GUARD = 'raise SystemExit("target code ran")\n'
DEPS = GUARD + 'def require_admin():\n    return "admin"\n'
MAIN = (
    GUARD
    + "from fastapi import FastAPI\n"
    + "from zzapp.routes.admin import router\n\n"
    + "app = FastAPI()\napp.include_router(router)\n"
)
ADMIN = (
    GUARD
    + "from fastapi import APIRouter, Depends\n"
    + "from zzapp.auth.deps import require_admin\n\n"
    + 'router = APIRouter(prefix="/admin")\n\n\n'
    + '@router.get("/users")\n'
    + "def list_users(user=Depends(require_admin)):\n"
    + "    return []\n"
)
UNGUARDED = "def list_secrets():"
GUARDED = "def list_secrets(user=Depends(require_admin)):"
ADMIN_PATH = "zzapp/routes/admin.py"
HEAD_ADMIN = ADMIN + f'\n\n@router.get("/secrets")\n{UNGUARDED}\n    return []\n'
APP: Tree = {"zzapp/auth/deps.py": DEPS, "zzapp/main.py": MAIN, ADMIN_PATH: ADMIN}
RULES = Manifest.model_validate(
    {
        "routes": {
            "rules": [
                {"id": "admin", "pattern": "/admin/**", "requires": "zzapp.auth.deps.require_admin"}
            ]
        }
    }
)

ELIGIBLE = Eligibility(eligible=True)
NOT_APPLIED = PatchSandboxResult(patch_applied=False, default_branch_tests_passed=False)
PASSING = PatchSandboxResult(patch_applied=True, default_branch_tests_passed=True)
HOLDS = PatchSandboxResult(
    patch_applied=True,
    default_branch_tests_passed=True,
    proof_failed_before=True,
    proof_passed_after=True,
)
ORDER = list(CHECK_ORDER)
BEFORE_RECHECK = ORDER.index("patch.original-finding")
NET_NEW_ORDER = [
    *ORDER[:BEFORE_RECHECK],
    "patch.protection",
    "patch.sandbox",
    "patch.original-finding",
]
MAY_SUGGEST = {"patch.rescan", "patch.original-finding", "patch.protection"}
DIFF_MARKER = "MARKER_DIFF_5521"
PROOF_MARKER = "MARKER_PROOF_6632"
TOOL_MARKER = "MARKER_TOOL_7743"
RAISED_MARKER = "MARKER_RAISED_8854"
NO_RUN: list[list[str]] = [[], ["left-out-by-cap"], ["check-error"]]
"""The ``patch.sandbox`` details of a result the sandbox port was not called for."""
KNOWN_DETAILS = {d.value for d in PatchDetail} | {code.value for code in ReasonCode} | {""}


class Scripted:
    """Well-formed output of the pinned version of each tool. Semgrep reports
    ``rule`` on every ``execute`` call of a target whose first argument is not
    one plain string literal; Gitleaks and Bandit report nothing. ``missing``
    names tools that are not found."""

    def __init__(self, rule: str = SQL_RULE, *, missing: Sequence[str] = ()) -> None:
        self.rule = rule
        self.missing = tuple(missing)
        self.tools: list[str] = []

    def __call__(self, call: ToolCall) -> RunResult:
        tool = call.argv[0]
        self.tools.append(tool)
        if tool in self.missing:
            return RunResult(exit_code=None, not_found=True)
        noise = TOOL_MARKER.encode("ascii")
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
            results = [hit for target in targets for hit in self._hits(call.cwd, target)]
            report: dict[str, object] = {
                "version": TOOL_PINS[tool],
                "results": results,
                "errors": [],
                "paths": {"scanned": targets},
            }
            call.outputs["json"].write_text(json.dumps(report), encoding="utf-8")
        return RunResult(exit_code=0, stdout=noise, stderr=noise)

    def _hits(self, cwd: Path, target: str) -> list[dict[str, object]]:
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
                    "check_id": self.rule,
                    "path": target,
                    "start": {"line": node.lineno, "col": 1},
                    "end": {"line": node.end_lineno or node.lineno},
                    "extra": {
                        "metadata": {"cwe": ["CWE-89: SQL injection"]},
                        "severity": "WARNING",
                    },
                }
            )
        return hits


def _options(
    runner: Scripted | None = None, *, max_sandbox_runs: int = MAX_SANDBOX_RUNS
) -> PatchOptions:
    scan = ScanConfig(runner=runner or Scripted(), semgrep_rule_dirs=())
    return PatchOptions(scan=scan, max_sandbox_runs=max_sandbox_runs)


def _write(root: Path, files: Mapping[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _ctx(
    tmp_path: Path,
    added: Mapping[str, str] | None = None,
    *,
    base: Mapping[str, str] = OTHER,
    manifest: Manifest | None = None,
    extra_head: Mapping[str, str] | None = None,
) -> ReviewContext:
    """A pull request that adds ``added`` (one SQL file unless told otherwise)
    to ``base``. ``extra_head`` are head files the pull request did not change."""
    files = dict(added if added is not None else {PATH: HEAD})
    zeros = "0" * 40
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(exist_ok=True)
    return ReviewContext(
        pr=PullRequestRef(
            repo="example/verify",
            repo_id=1,
            pr_number=1,
            head_sha=zeros,
            base_sha=zeros,
            base_ref="main",
            head_repo_id=1,
            author_id=1,
            installation_id=1,
        ),
        manifest=manifest if manifest is not None else Manifest(),
        head_dir=_write(tmp_path / "head", {**base, **files, **(extra_head or {})}),
        merge_base_dir=_write(tmp_path / "base", base),
        default_branch_dir=_write(tmp_path / "default", base),
        changed_files=tuple(ChangedFile(path=name, status="added") for name in sorted(files)),
        artifact_dir=artifacts,
    )


def _scan(ctx: ReviewContext, rule: str = SQL_RULE) -> tuple[Finding, ...]:
    return stages.scan(ctx, config=_options(Scripted(rule)).scan).findings


def _new(findings: Sequence[Finding]) -> list[Finding]:
    return [
        f for f in findings if f.finding_class is FindingClass.SAST and f.novelty is Novelty.NEW
    ]


def _target(findings: Sequence[Finding]) -> Finding:
    (finding,) = _new(findings)
    return finding


def _diff(after: str, before: str = HEAD, path: str = PATH) -> str:
    lines = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        f"a/{path}",
        f"b/{path}",
    )
    return "".join(lines)


def _proposal(finding: Finding | str, after: str = FIXED, before: str = HEAD) -> PatchProposal:
    finding_id = finding if isinstance(finding, str) else finding.finding_id
    path = PATH if isinstance(finding, str) or finding.file is None else finding.file
    return PatchProposal(
        target_finding_ids=[finding_id], unified_diff=_diff(after, before=before, path=path)
    )


def _net_new(finding_id: str = NET_NEW_ID) -> Finding:
    """A finding of the model's own in the ledger file, as the corroborate
    stage writes one."""
    return examples.finding().model_copy(
        update={
            "fingerprint": "nn1",
            "finding_id": finding_id,
            "source": FindingSource.LLM,
            "kind": FindingKind.LLM_NET_NEW,
            "tool": "crossguard-llm",
            "rule_id": "CWE-330",
            "cwe": "CWE-330",
            "file": LEDGER,
            "lines": LineRange(start=6, end=6),
            "enclosing_function": "read_entry",
            "resolution": None,
            "resolution_reason": None,
            "sarif_ref": None,
        }
    )


def _ledger_proposal(after: str = LEDGER_FIXED) -> PatchProposal:
    return PatchProposal(
        target_finding_ids=[NET_NEW_ID],
        unified_diff=_diff(after, before=LEDGER_HEAD, path=LEDGER),
    )


def _proof(
    finding_id: str = NET_NEW_ID, path: str = PROOF_PATH, source: str = PROOF_SOURCE
) -> ProofTest:
    return ProofTest(target_finding_id=finding_id, test_file=path, test_source=source)


def _route_ctx(tmp_path: Path) -> tuple[ReviewContext, Finding]:
    zeros = "0" * 40
    ctx = ReviewContext(
        pr=PullRequestRef(
            repo="example/verify",
            repo_id=1,
            pr_number=1,
            head_sha=zeros,
            base_sha=zeros,
            base_ref="main",
            head_repo_id=1,
            author_id=1,
            installation_id=1,
        ),
        manifest=RULES,
        head_dir=_write(tmp_path / "head", APP | {ADMIN_PATH: HEAD_ADMIN}),
        merge_base_dir=_write(tmp_path / "base", APP),
        default_branch_dir=_write(tmp_path / "default", APP),
        changed_files=(ChangedFile(path=ADMIN_PATH, status="modified"),),
    )
    (finding,) = [
        f
        for f in stages.manifest_checks(ctx)
        if f.kind is FindingKind.ROUTE_AUTH_VIOLATION and f.novelty is Novelty.NEW
    ]
    return ctx, finding


def _route_proposal(finding: Finding, after: str) -> PatchProposal:
    return PatchProposal(
        target_finding_ids=[finding.finding_id],
        unified_diff=_diff(after, before=HEAD_ADMIN, path=ADMIN_PATH),
    )


class Raising(FakePatchSandbox):
    """A sandbox port that raises on the calls whose number is in ``on``
    (every call when ``on`` is empty) and answers ``result`` on the others."""

    def __init__(
        self,
        result: PatchSandboxResult | None = None,
        *,
        on: Sequence[int] = (),
        error: BaseException | None = None,
    ) -> None:
        super().__init__(result)
        self._on = tuple(on)
        self._error = error if error is not None else RuntimeError(RAISED_MARKER)

    def run(self, request: PatchSandboxRequest) -> PatchSandboxResult:
        self.requests.append(request)
        if not self._on or len(self.requests) in self._on:
            raise self._error
        return self.result


@pytest.fixture(autouse=True)
def temp_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Where the stage and the scan make their temporary directories."""
    root = tmp_path / "temp-root"
    root.mkdir()
    monkeypatch.setenv("TMPDIR", str(root))
    monkeypatch.setattr(tempfile, "tempdir", str(root))
    return root


def _lines(patch: PatchVerification) -> list[tuple[str, bool, str]]:
    return [(check.name, check.passed, check.detail) for check in patch.checks]


def _sandbox_checks(patch: PatchVerification) -> list[str]:
    return [check.detail for check in patch.checks if check.name == "patch.sandbox"]


def _hold(patches: Sequence[PatchVerification], sandbox: FakePatchSandbox) -> None:
    """What holds for every result of this file (D-19, D-21)."""
    for patch in patches:
        names = [check.name for check in patch.checks]
        assert set(names) <= set(ORDER) and len(names) == len(set(names))
        assert {check.detail for check in patch.checks} <= KNOWN_DETAILS
        failed = [check for check in patch.checks if not check.passed]
        if not patch.unverified_suggestion:
            assert all(check.detail == "reported-in-safe-form" for check in failed[:-1])
            assert failed[-1:] == [c for c in patch.checks[-1:] if not c.passed]
        if patch.proof_holds is True:
            assert patch.accepted is True and patch.proof is not None
        if patch.proof is None:
            assert patch.proof_holds is None
        else:
            assert patch.proof_holds is not None
        if patch.unverified_suggestion:
            assert patch.accepted is False
            assert {check.name for check in failed} <= MAY_SUGGEST
            assert "patch.sandbox" not in names and patch.proof is None
        if patch.accepted:
            assert sorted(names) == sorted(ORDER)
            assert all(check.passed for check in patch.checks)
        else:
            assert failed, "a result that is not accepted names the check that stopped it"
        sent = [r for r in sandbox.requests if r.proposal == patch.proposal]
        ran = [
            p for p in patches if p.proposal == patch.proposal and _sandbox_checks(p) not in NO_RUN
        ]
        assert len(sent) == len(ran)
        if patch.proof is not None:
            assert any(request.proof == patch.proof for request in sent)


def _stage(
    ctx: ReviewContext,
    findings: Sequence[Finding],
    proposals: Sequence[PatchProposal],
    sandbox: FakePatchSandbox,
    *,
    proofs: Sequence[ProofTest] = (),
    options: PatchOptions | None = None,
) -> tuple[PatchVerification, ...]:
    """One call of the stage in an eligible run. Nothing of its own is left
    in the temporary root, and every result is held to ``_hold``."""
    root = tempfile.gettempdir()
    listed = sorted(os.listdir(root))
    result = verify_patch(
        ctx,
        tuple(findings),
        tuple(proposals),
        tuple(proofs),
        ELIGIBLE,
        sandbox,
        options=options or _options(),
    )
    assert sorted(os.listdir(root)) == listed
    assert [patch.proposal for patch in result] == list(proposals)
    _hold(result, sandbox)
    return result


def _stopped(
    patch: PatchVerification, name: str, detail: str, order: Sequence[str] = ORDER
) -> None:
    """``patch`` was refused at the check ``name``: every check before it was
    made in order and passed, and it is neither accepted nor a suggestion."""
    position = list(order).index(name)
    assert [check.name for check in patch.checks] == list(order)[: position + 1]
    assert [check.passed for check in patch.checks] == [True] * position + [False]
    assert _lines(patch)[-1] == (name, False, detail)
    assert patch.accepted is False
    assert patch.unverified_suggestion is False


def _suggested(
    patch: PatchVerification, detail: str, *, also: str = "", net_new: bool = False
) -> None:
    """``patch`` passed every check up to the re-check, which no check could
    confirm: an unverified suggestion, never accepted. ``also``: what else it
    changes, by the word of ``patch.protection``. ``net_new``: a finding of the
    model's own, whose re-check comes last."""
    failed = [("patch.original-finding", False, detail)]
    if not net_new:
        failed.append(("patch.protection", not also, also))
    passed = [*ORDER[:BEFORE_RECHECK], *(["patch.protection"] if net_new else [])]
    assert _lines(patch) == [(name, True, "") for name in passed] + failed
    assert patch.accepted is False
    assert patch.unverified_suggestion is True
    assert patch.proof is None and patch.proof_holds is None


def _one(
    tmp_path: Path, after: str, *, runner: Scripted | None = None
) -> tuple[PatchVerification, FakePatchSandbox]:
    """The SQL finding and one proposal that turns the head file into ``after``."""
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    sandbox = FakePatchSandbox(PASSING)
    proposal = _proposal(_target(findings), after)
    (patch,) = _stage(ctx, findings, (proposal,), sandbox, options=_options(runner))
    return patch, sandbox


# ------------------------------------------------------------------ patch.target


def test_two_target_ids_are_refused(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    proposal = PatchProposal(
        target_finding_ids=[_target(findings).finding_id, "other:0"], unified_diff=_diff(FIXED)
    )
    sandbox = FakePatchSandbox(PASSING)
    (patch,) = _stage(ctx, findings, (proposal,), sandbox)
    _stopped(patch, "patch.target", "not-one-target")
    assert sandbox.requests == []


def test_an_id_no_finding_of_the_run_has_is_refused(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    sandbox = FakePatchSandbox(PASSING)
    (patch,) = _stage(ctx, findings, (_proposal("nobody:0"),), sandbox)
    _stopped(patch, "patch.target", "unknown-finding")
    assert sandbox.requests == []


def test_an_id_that_two_different_findings_carry_names_neither(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    target = _target(findings)
    twin = target.model_copy(update={"lines": LineRange(start=7, end=7)})
    sandbox = FakePatchSandbox(PASSING)
    (patch,) = _stage(ctx, (*findings, twin), (_proposal(target),), sandbox)
    _stopped(patch, "patch.target", "unknown-finding")
    assert sandbox.requests == []


def test_a_pre_existing_finding_is_refused(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    target = _target(_scan(ctx)).model_copy(update={"novelty": Novelty.PRE_EXISTING})
    sandbox = FakePatchSandbox(PASSING)
    (patch,) = _stage(ctx, (target,), (_proposal(target),), sandbox)
    _stopped(patch, "patch.target", "not-new")
    assert sandbox.requests == []


@pytest.mark.parametrize(
    "update",
    [
        {"finding_class": FindingClass.SECRET},
        {"finding_class": FindingClass.SCA},
        {"finding_class": FindingClass.POLICY, "kind": FindingKind.TOOL_ERROR},
        {"finding_class": FindingClass.POLICY, "kind": FindingKind.MANIFEST_MISSING},
        {"finding_class": FindingClass.POLICY, "kind": FindingKind.FILE_NOT_ANALYSED},
        {"finding_class": FindingClass.SECRET, "kind": FindingKind.LLM_NET_NEW},
    ],
    ids=["secret", "sca", "coverage", "manifest", "not-analysed", "secret-of-the-model"],
)
def test_a_finding_that_may_not_be_patched_is_refused(
    tmp_path: Path, update: dict[str, object]
) -> None:
    ctx = _ctx(tmp_path)
    target = _target(_scan(ctx)).model_copy(update=update)
    sandbox = FakePatchSandbox(PASSING)
    (patch,) = _stage(ctx, (target,), (_proposal(target),), sandbox)
    _stopped(patch, "patch.target", "not-patchable")
    assert sandbox.requests == []


def test_a_finding_without_lines_is_refused(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    target = _target(_scan(ctx)).model_copy(update={"lines": None})
    sandbox = FakePatchSandbox(PASSING)
    (patch,) = _stage(ctx, (target,), (_proposal(target),), sandbox)
    _stopped(patch, "patch.target", "no-location")
    assert sandbox.requests == []


@pytest.mark.parametrize("novelty", [Novelty.NEW, Novelty.PRE_EXISTING])
def test_a_finding_in_a_file_that_holds_a_secret_finding_is_refused(
    tmp_path: Path, novelty: Novelty
) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    target = _target(findings)
    secret = target.model_copy(
        update={
            "finding_id": "secret:0",
            "fingerprint": "secret",
            "finding_class": FindingClass.SECRET,
            "novelty": novelty,
        }
    )
    sandbox = FakePatchSandbox(PASSING)
    (patch,) = _stage(ctx, (*findings, secret), (_proposal(target),), sandbox)
    _stopped(patch, "patch.target", "secret-file")
    assert sandbox.requests == []


# ------------------------------------------------------------------ the code checks


def test_a_diff_for_another_file_is_refused(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    proposal = PatchProposal(
        target_finding_ids=[_target(findings).finding_id],
        unified_diff=_diff("VALUE = 2\n", before="VALUE = 1\n", path="app/other.py"),
    )
    sandbox = FakePatchSandbox(PASSING)
    (patch,) = _stage(ctx, findings, (proposal,), sandbox)
    _stopped(patch, "patch.shape", "other-file")
    assert sandbox.requests == []


def test_a_diff_that_does_not_apply_is_refused(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    elsewhere = HEAD.replace("find_user", "find_account")
    proposal = _proposal(
        _target(findings), elsewhere.replace(BUILT, PARAMETERISED), before=elsewhere
    )
    sandbox = FakePatchSandbox(PASSING)
    (patch,) = _stage(ctx, findings, (proposal,), sandbox)
    _stopped(patch, "patch.applies", "does-not-apply")
    assert sandbox.requests == []


def test_without_git_every_proposal_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    empty = tmp_path / "no-tools"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    sandbox = FakePatchSandbox(PASSING)
    (patch,) = _stage(ctx, findings, (_proposal(_target(findings)),), sandbox)
    _stopped(patch, "patch.applies", "git-not-available")
    assert sandbox.requests == []


def test_a_change_outside_the_window_is_refused(tmp_path: Path) -> None:
    far = FIXED.replace("    return text\n", "    return text.strip()\n")
    patch, sandbox = _one(tmp_path, far)
    _stopped(patch, "patch.place", "outside-window")
    assert sandbox.requests == []


def test_an_added_import_is_refused(tmp_path: Path) -> None:
    patch, sandbox = _one(tmp_path, "import os\n" + FIXED)
    _stopped(patch, "patch.added-lines", "adds-import")
    assert sandbox.requests == []


def test_an_added_process_exit_is_refused(tmp_path: Path) -> None:
    patch, sandbox = _one(tmp_path, HEAD.replace(BUILT, PARAMETERISED + "    sys.exit(0)\n"))
    _stopped(patch, "patch.added-lines", "adds-exit-or-test-hook")
    assert sandbox.requests == []


def test_a_new_finding_in_the_patched_tree_is_refused(tmp_path: Path) -> None:
    second = """    cur.execute("delete from log where name = '" + name + "'")\n"""
    patch, sandbox = _one(tmp_path, HEAD.replace(BUILT, PARAMETERISED + second))
    _stopped(patch, "patch.rescan", "new-finding")
    assert sandbox.requests == []


@pytest.mark.parametrize("tool", ["gitleaks", "semgrep", "bandit"])
def test_a_scanner_that_is_not_found_refuses_the_proposal(tmp_path: Path, tool: str) -> None:
    patch, sandbox = _one(tmp_path, FIXED, runner=Scripted(missing=(tool,)))
    _stopped(patch, "patch.rescan", "tool-error")
    assert sandbox.requests == []


def test_a_removed_call_is_refused(tmp_path: Path) -> None:
    patch, sandbox = _one(tmp_path, REMOVED)
    _stopped(patch, "patch.original-finding", "sink-gone")
    assert sandbox.requests == []


def test_a_call_that_is_still_built_from_its_parameter_is_refused(tmp_path: Path) -> None:
    still = """    cur.execute("select * from users where name = '%s'" % name)\n"""
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    sandbox = FakePatchSandbox(PASSING)
    # The scripted rule still reports the line, with another text: a new finding.
    (patch,) = _stage(
        ctx, findings, (_proposal(_target(findings), HEAD.replace(BUILT, still)),), sandbox
    )
    _stopped(patch, "patch.rescan", "new-finding")
    assert sandbox.requests == []


# ------------------------------------------------------------------ no check could confirm


def test_a_call_put_behind_if_false_is_an_unverified_suggestion_and_gets_no_sandbox_run(
    tmp_path: Path,
) -> None:
    disabled = HEAD.replace(BUILT, "    if False:\n    " + BUILT)
    patch, sandbox = _one(tmp_path, disabled)
    _suggested(patch, "excluded-form", also="changes-a-guard")
    assert sandbox.requests == []


def test_a_hard_coded_argument_is_an_unverified_suggestion_and_gets_no_sandbox_run(
    tmp_path: Path,
) -> None:
    constant = HEAD.replace(BUILT, '    cur.execute("select * from users")\n')
    patch, sandbox = _one(tmp_path, constant)
    _suggested(patch, "excluded-form", also="changes-the-query")
    assert sandbox.requests == []


def test_a_rule_the_sink_table_does_not_know_is_an_unverified_suggestion(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx, OWN_RULE)
    target = _target(findings)
    assert target.rule_id == OWN_RULE
    sandbox = FakePatchSandbox(PASSING)
    options = _options(Scripted(OWN_RULE))
    (patch,) = _stage(ctx, findings, (_proposal(target),), sandbox, options=options)
    _suggested(patch, "no-check-available")
    assert sandbox.requests == []


def test_a_proposal_that_failed_an_earlier_check_is_never_a_suggestion(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx, OWN_RULE)
    sandbox = FakePatchSandbox(PASSING)
    options = _options(Scripted(OWN_RULE))
    proposal = _proposal(_target(findings), "import os\n" + FIXED)
    (patch,) = _stage(ctx, findings, (proposal,), sandbox, options=options)
    _stopped(patch, "patch.added-lines", "adds-import")
    assert sandbox.requests == []


# ------------------------------------------------------------------ route findings


def test_a_route_patch_that_attaches_the_rules_dependency_is_accepted(tmp_path: Path) -> None:
    ctx, finding = _route_ctx(tmp_path)
    sandbox = FakePatchSandbox(PASSING)
    proposal = _route_proposal(finding, HEAD_ADMIN.replace(UNGUARDED, GUARDED))
    (patch,) = _stage(ctx, (finding,), (proposal,), sandbox)
    assert patch.accepted is True
    assert _lines(patch) == [(name, True, "") for name in ORDER]
    (request,) = sandbox.requests
    assert request.targets == (finding,)
    assert request.proof is None


def test_a_route_that_still_violates_is_refused(tmp_path: Path) -> None:
    ctx, finding = _route_ctx(tmp_path)
    sandbox = FakePatchSandbox(PASSING)
    still = HEAD_ADMIN.replace(f"{UNGUARDED}\n    return []\n", f"{UNGUARDED}\n    return [1]\n")
    (patch,) = _stage(ctx, (finding,), (_route_proposal(finding, still),), sandbox)
    _stopped(patch, "patch.original-finding", "route-still-violates")
    assert sandbox.requests == []


def test_a_patch_that_removes_the_route_is_an_unverified_suggestion(tmp_path: Path) -> None:
    ctx, finding = _route_ctx(tmp_path)
    sandbox = FakePatchSandbox(PASSING)
    gone = HEAD_ADMIN.replace('@router.get("/secrets")\n', "")
    (patch,) = _stage(ctx, (finding,), (_route_proposal(finding, gone),), sandbox)
    _suggested(patch, "route-gone", also="changes-a-guard")
    assert sandbox.requests == []


# ------------------------------------------------------------------ findings of the model's own


def _net_new_run(
    tmp_path: Path,
    result: PatchSandboxResult,
    *,
    proofs: Sequence[ProofTest] | None = None,
    after: str = LEDGER_FIXED,
    extra_head: Mapping[str, str] | None = None,
    options: PatchOptions | None = None,
) -> tuple[PatchVerification, FakePatchSandbox]:
    ctx = _ctx(tmp_path, {LEDGER: LEDGER_HEAD}, manifest=PROOFS, extra_head=extra_head)
    sandbox = FakePatchSandbox(result)
    (patch,) = _stage(
        ctx,
        (_net_new(),),
        (_ledger_proposal(after),),
        sandbox,
        proofs=(_proof(),) if proofs is None else proofs,
        options=options,
    )
    return patch, sandbox


def test_a_usable_proof_goes_to_the_sandbox_and_a_proof_that_holds_is_accepted(
    tmp_path: Path,
) -> None:
    patch, sandbox = _net_new_run(tmp_path, HOLDS)
    (request,) = sandbox.requests
    assert request.proof == _proof()
    assert request.targets == (_net_new(),)
    assert patch.accepted is True
    assert patch.proof == _proof()
    assert patch.proof_holds is True
    assert _lines(patch) == [(name, True, "") for name in NET_NEW_ORDER]


def test_a_proof_that_did_not_fail_before_is_not_accepted(tmp_path: Path) -> None:
    result = PatchSandboxResult(True, True, proof_failed_before=False, proof_passed_after=True)
    patch, sandbox = _net_new_run(tmp_path, result)
    _stopped(patch, "patch.original-finding", "proof-did-not-fail-before", NET_NEW_ORDER)
    assert patch.proof == _proof() and patch.proof_holds is False
    assert len(sandbox.requests) == 1


def test_a_proof_that_did_not_pass_after_is_not_accepted(tmp_path: Path) -> None:
    result = PatchSandboxResult(True, True, proof_failed_before=True, proof_passed_after=False)
    patch, _ = _net_new_run(tmp_path, result)
    _stopped(patch, "patch.original-finding", "proof-did-not-pass-after", NET_NEW_ORDER)
    assert patch.proof == _proof() and patch.proof_holds is False


@pytest.mark.parametrize(
    ("before", "after", "detail"),
    [
        (None, True, "proof-did-not-fail-before"),
        (True, None, "proof-did-not-pass-after"),
        (None, None, "proof-did-not-fail-before"),
    ],
)
def test_a_proof_result_the_sandbox_did_not_report_is_not_accepted(
    tmp_path: Path, before: bool | None, after: bool | None, detail: str
) -> None:
    result = PatchSandboxResult(True, True, proof_failed_before=before, proof_passed_after=after)
    patch, _ = _net_new_run(tmp_path, result)
    _stopped(patch, "patch.original-finding", detail, NET_NEW_ORDER)
    assert patch.proof_holds is False


def test_a_proof_that_holds_counts_for_nothing_when_the_tests_did_not_pass(tmp_path: Path) -> None:
    result = PatchSandboxResult(True, False, proof_failed_before=True, proof_passed_after=True)
    patch, _ = _net_new_run(tmp_path, result)
    _stopped(patch, "patch.sandbox", "tests-not-passed", NET_NEW_ORDER)
    assert patch.proof == _proof()
    assert patch.proof_holds is False


def test_a_proof_that_holds_counts_for_nothing_when_the_patch_was_not_applied(
    tmp_path: Path,
) -> None:
    result = PatchSandboxResult(False, True, proof_failed_before=True, proof_passed_after=True)
    patch, _ = _net_new_run(tmp_path, result)
    _stopped(patch, "patch.sandbox", "not-applied", NET_NEW_ORDER)
    assert patch.proof_holds is False


def test_without_a_proof_a_finding_of_the_model_is_at_most_a_suggestion(tmp_path: Path) -> None:
    patch, sandbox = _net_new_run(tmp_path, HOLDS, proofs=())
    _suggested(patch, "no-check-available", net_new=True)
    assert sandbox.requests == []


def test_a_proof_for_another_finding_is_not_used(tmp_path: Path) -> None:
    patch, sandbox = _net_new_run(tmp_path, HOLDS, proofs=(_proof("nn2:0"),))
    _suggested(patch, "no-check-available", net_new=True)
    assert sandbox.requests == []


def test_a_proof_whose_path_now_exists_at_the_head_is_refused_again(tmp_path: Path) -> None:
    extra = {PROOF_PATH: "def test_old():\n    pass\n"}
    patch, sandbox = _net_new_run(tmp_path, HOLDS, extra_head=extra)
    _suggested(patch, "no-check-available", net_new=True)
    assert sandbox.requests == []


def test_the_first_proof_the_rules_keep_is_the_one_sent(tmp_path: Path) -> None:
    refused = _proof(source="def pytest_configure(config):\n    pass\n")
    other = _proof(path="tests/test_second.py")
    ctx = _ctx(tmp_path, {LEDGER: LEDGER_HEAD}, manifest=PROOFS)
    assert proof_refusal(refused, ctx) is not None
    assert proof_refusal(other, ctx) is None
    sandbox = FakePatchSandbox(HOLDS)
    (patch,) = _stage(
        ctx, (_net_new(),), (_ledger_proposal(),), sandbox, proofs=(refused, other, _proof())
    )
    (request,) = sandbox.requests
    assert request.proof == other
    assert patch.proof == other and patch.proof_holds is True and patch.accepted is True


def test_a_patch_that_failed_a_code_check_is_no_suggestion_and_its_proof_is_not_sent(
    tmp_path: Path,
) -> None:
    patch, sandbox = _net_new_run(tmp_path, HOLDS, after="import os\n" + LEDGER_FIXED)
    _stopped(patch, "patch.added-lines", "adds-import")
    assert patch.proof is None and patch.proof_holds is None
    assert sandbox.requests == []


def test_a_proof_is_never_sent_for_a_scanner_finding(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, manifest=PROOFS)
    findings = _scan(ctx)
    target = _target(findings)
    sandbox = FakePatchSandbox(HOLDS)
    (patch,) = _stage(
        ctx, findings, (_proposal(target),), sandbox, proofs=(_proof(target.finding_id),)
    )
    (request,) = sandbox.requests
    assert request.proof is None
    assert patch.accepted is True and patch.proof is None and patch.proof_holds is None


# ------------------------------------------------------------------ the cap


def _nine(tmp_path: Path) -> tuple[ReviewContext, tuple[Finding, ...], list[PatchProposal]]:
    """Nine files with one SQL finding each, and for each a proposal that
    passes every code check, in reversed order of the target ids."""
    files = {f"app/u{n}.py": SMALL for n in range(1, 10)}
    ctx = _ctx(tmp_path, files)
    findings = _scan(ctx)
    new = sorted(_new(findings), key=lambda f: f.finding_id, reverse=True)
    assert len(new) == 9
    fixed = SMALL.replace(BUILT, PARAMETERISED)
    return ctx, findings, [_proposal(finding, fixed, before=SMALL) for finding in new]


@pytest.mark.parametrize(
    ("asked", "runs"),
    [(MAX_SANDBOX_RUNS, 8), (50, 8), (3, 3), (1, 1), (0, 0), (-4, 0)],
)
def test_at_most_eight_sandbox_runs_in_sorted_order_of_the_target_ids(
    tmp_path: Path, asked: int, runs: int
) -> None:
    ctx, findings, proposals = _nine(tmp_path)
    sandbox = FakePatchSandbox(PASSING)
    options = _options(max_sandbox_runs=asked)

    patches = _stage(ctx, findings, proposals, sandbox, options=options)

    ids = sorted(proposal.target_finding_ids[0] for proposal in proposals)
    assert [request.targets[0].finding_id for request in sandbox.requests] == ids[:runs]
    by_id = {patch.proposal.target_finding_ids[0]: patch for patch in patches}
    for finding_id in ids[:runs]:
        assert by_id[finding_id].accepted is True
    for finding_id in ids[runs:]:
        _stopped(by_id[finding_id], "patch.sandbox", "left-out-by-cap")
    counts = patch_counts(patches)
    assert (counts.sandbox_runs, counts.left_out_by_cap, counts.accepted) == (runs, 9 - runs, runs)


def test_a_proposal_that_failed_a_code_check_uses_up_no_run(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, {"app/u1.py": SMALL, "app/u2.py": SMALL})
    findings = _scan(ctx)
    first, second = sorted(_new(findings), key=lambda f: f.finding_id)
    removed = SMALL.replace(BUILT, "    del name\n")
    fixed = SMALL.replace(BUILT, PARAMETERISED)
    proposals = (_proposal(second, fixed, before=SMALL), _proposal(first, removed, before=SMALL))
    sandbox = FakePatchSandbox(PASSING)

    kept, refused = _stage(ctx, findings, proposals, sandbox, options=_options(max_sandbox_runs=1))

    _stopped(refused, "patch.original-finding", "sink-gone")
    assert kept.accepted is True
    assert [request.targets for request in sandbox.requests] == [(second,)]


def test_a_proposal_left_out_by_the_cap_has_no_proof_and_is_no_suggestion(tmp_path: Path) -> None:
    patch, sandbox = _net_new_run(tmp_path, HOLDS, options=_options(max_sandbox_runs=0))
    _stopped(patch, "patch.sandbox", "left-out-by-cap", NET_NEW_ORDER)
    assert patch.proof is None and patch.proof_holds is None
    assert sandbox.requests == []


# ------------------------------------------------------------------ a sandbox port that raises


def _two(tmp_path: Path) -> tuple[ReviewContext, tuple[Finding, ...], list[PatchProposal]]:
    """Two files with one SQL finding each and a proposal for each that
    passes every code check, in sorted order of the target ids."""
    ctx = _ctx(tmp_path, {"app/u1.py": SMALL, "app/u2.py": SMALL})
    findings = _scan(ctx)
    fixed = SMALL.replace(BUILT, PARAMETERISED)
    new = sorted(_new(findings), key=lambda f: f.finding_id)
    return ctx, findings, [_proposal(finding, fixed, before=SMALL) for finding in new]


def test_a_sandbox_port_that_raises_on_every_call_refuses_every_proposal(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    ctx, findings, proposals = _two(tmp_path)
    sandbox = Raising()

    patches = _stage(ctx, findings, proposals, sandbox)

    assert len(sandbox.requests) == 2
    for patch in patches:
        _stopped(patch, "patch.sandbox", "sandbox-error")
        assert patch.proof is None and patch.proof_holds is None
    stored = TypeAdapter(tuple[PatchVerification, ...]).dump_json(patches).decode("utf-8")
    assert RAISED_MARKER not in stored + caplog.text
    assert "RuntimeError" not in stored + caplog.text
    counts = patch_counts(patches)
    assert (counts.sandbox_runs, counts.sandbox_errors, counts.accepted) == (2, 2, 0)
    assert counts.refused == (DroppedCount("patch.sandbox", 2),)


def test_the_stage_goes_on_after_a_call_of_the_sandbox_port_raised(tmp_path: Path) -> None:
    ctx, findings, proposals = _two(tmp_path)
    sandbox = Raising(PASSING, on=(1,))

    first, second = _stage(ctx, findings, proposals, sandbox)

    _stopped(first, "patch.sandbox", "sandbox-error")
    assert second.accepted is True
    assert [check.name for check in second.checks] == ORDER
    assert [request.proposal for request in sandbox.requests] == proposals
    counts = patch_counts((first, second))
    assert (counts.sandbox_runs, counts.sandbox_errors, counts.accepted) == (2, 1, 1)


def test_a_call_that_raised_is_one_of_the_runs_under_the_cap(tmp_path: Path) -> None:
    ctx, findings, proposals = _two(tmp_path)
    sandbox = Raising(PASSING, on=(1,))

    first, second = _stage(ctx, findings, proposals, sandbox, options=_options(max_sandbox_runs=1))

    _stopped(first, "patch.sandbox", "sandbox-error")
    _stopped(second, "patch.sandbox", "left-out-by-cap")
    assert len(sandbox.requests) == 1


def test_a_sandbox_port_that_raises_with_a_proof_sent_holds_no_proof(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, {LEDGER: LEDGER_HEAD}, manifest=PROOFS)
    sandbox = Raising()
    (patch,) = _stage(ctx, (_net_new(),), (_ledger_proposal(),), sandbox, proofs=(_proof(),))
    _stopped(patch, "patch.sandbox", "sandbox-error", NET_NEW_ORDER)
    assert patch.proof == _proof()
    assert patch.proof_holds is False


def test_a_sandbox_port_that_returns_no_result_refuses_the_proposal(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)

    class Empty(FakePatchSandbox):
        def run(self, request: PatchSandboxRequest) -> PatchSandboxResult:
            self.requests.append(request)
            return cast("PatchSandboxResult", None)

    (patch,) = _stage(ctx, findings, (_proposal(_target(findings)),), Empty())
    _stopped(patch, "patch.sandbox", "sandbox-error")


def test_a_result_whose_fields_are_not_booleans_accepts_nothing(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    truthy = PatchSandboxResult(
        patch_applied=cast("bool", "yes"), default_branch_tests_passed=cast("bool", 1)
    )
    (patch,) = _stage(ctx, findings, (_proposal(_target(findings)),), FakePatchSandbox(truthy))
    _stopped(patch, "patch.sandbox", "not-applied")


def test_an_interrupt_in_the_sandbox_port_is_not_caught_and_leaves_no_workspace(
    tmp_path: Path, temp_root: Path
) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    listed = sorted(os.listdir(temp_root))
    sandbox = Raising(error=KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        verify_patch(
            ctx,
            findings,
            (_proposal(_target(findings)),),
            (),
            ELIGIBLE,
            sandbox,
            options=_options(),
        )
    assert sorted(os.listdir(temp_root)) == listed


# ------------------------------------------------------------------ this lane's own code raising


def test_an_exception_inside_a_check_refuses_that_proposal_and_the_stage_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    ctx, findings, proposals = _two(tmp_path)
    real = check_place
    calls: list[int] = []

    def broken(*args: object, **kwargs: object) -> object:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError(RAISED_MARKER)
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(verification, "check_place", broken)
    sandbox = FakePatchSandbox(PASSING)

    first, second = _stage(ctx, findings, proposals, sandbox)

    _stopped(first, "patch.place", "check-error")
    assert second.accepted is True
    assert [request.proposal for request in sandbox.requests] == proposals[1:]
    assert RAISED_MARKER not in caplog.text
    assert patch_counts((first, second)).refused == (DroppedCount("patch.place", 1),)


@pytest.mark.parametrize(
    ("name", "check"),
    [
        ("_target", "patch.target"),
        ("check_shape", "patch.shape"),
        ("apply_patch", "patch.applies"),
        ("check_added_lines", "patch.added-lines"),
        ("rescan", "patch.rescan"),
        ("recheck_scanner_finding", "patch.original-finding"),
        ("PatchSandboxRequest", "patch.sandbox"),
    ],
)
def test_whichever_check_raises_the_proposal_is_refused_at_that_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, check: str
) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)

    def broken(*args: object, **kwargs: object) -> object:
        raise RuntimeError(RAISED_MARKER)

    monkeypatch.setattr(verification, name, broken)
    sandbox = FakePatchSandbox(PASSING)

    (patch,) = _stage(ctx, findings, (_proposal(_target(findings)),), sandbox)

    _stopped(patch, check, "check-error")
    assert sandbox.requests == []


def test_an_exception_while_the_proof_is_picked_refuses_and_sends_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **kwargs: object) -> object:
        raise RuntimeError(RAISED_MARKER)

    monkeypatch.setattr(verification, "_usable_proof", broken)
    patch, sandbox = _net_new_run(tmp_path, HOLDS)
    assert [check.name for check in patch.checks] == [
        *ORDER[:BEFORE_RECHECK],
        "patch.protection",
        "patch.original-finding",
    ]
    assert _lines(patch)[-1] == ("patch.original-finding", False, "check-error")
    assert patch.accepted is False and patch.unverified_suggestion is False
    assert patch.proof is None and sandbox.requests == []


# ------------------------------------------------------------------ several proposals


def test_two_proposals_for_one_finding_come_back_in_input_order(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = _scan(ctx)
    target = _target(findings)
    proposals = (_proposal(target, REMOVED), _proposal(target))
    sandbox = FakePatchSandbox(PASSING)

    refused, accepted = _stage(ctx, findings, proposals, sandbox)

    _stopped(refused, "patch.original-finding", "sink-gone")
    assert accepted.accepted is True
    assert [request.proposal for request in sandbox.requests] == [proposals[1]]


def test_a_result_is_the_same_whatever_else_is_in_the_call(tmp_path: Path) -> None:
    ctx, findings, proposals = _two(tmp_path)
    together = _stage(ctx, findings, proposals, FakePatchSandbox(PASSING))
    alone = [
        _stage(ctx, findings, (proposal,), FakePatchSandbox(PASSING))[0] for proposal in proposals
    ]
    assert list(together) == alone
    backwards = _stage(ctx, findings, proposals[::-1], FakePatchSandbox(PASSING))
    assert list(backwards) == alone[::-1]


# ------------------------------------------------------------------ nothing of a model or a tool


def test_no_text_of_a_diff_a_proof_or_a_tool_is_in_a_check_or_a_log(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    ctx = _ctx(tmp_path, {PATH: HEAD, LEDGER: LEDGER_HEAD}, manifest=PROOFS)
    findings = (*_scan(ctx), _net_new())
    target = _target([f for f in findings if f.kind is FindingKind.SCANNER_FINDING])
    marked = PARAMETERISED.rstrip("\n") + f"  # {DIFF_MARKER} is new\n"
    ledger = LEDGER_FIXED.replace("token_hex(32)\n", f"token_hex(32)  # {DIFF_MARKER} is new\n")
    proof = _proof(source=f"def test_x(client):\n    assert client, '{PROOF_MARKER}'\n")
    proposals = (
        _proposal(target, HEAD.replace(BUILT, marked)),
        _proposal(target, HEAD.replace(BUILT, f"    import os  # {DIFF_MARKER} is new\n")),
        _proposal(target, FIXED.replace("find_user", f"find_{DIFF_MARKER}"), before=HEAD),
        _ledger_proposal(ledger),
    )

    patches = _stage(ctx, findings, proposals, FakePatchSandbox(HOLDS), proofs=(proof,))

    assert [patch.accepted for patch in patches] == [True, False, False, True]
    seen = " ".join(str(_lines(patch)) for patch in patches) + caplog.text
    for marker in (DIFF_MARKER, PROOF_MARKER, TOOL_MARKER):
        assert marker not in seen
    counts = patch_counts(patches)
    assert DIFF_MARKER not in repr(counts) and PROOF_MARKER not in repr(counts)


# ------------------------------------------------------------------ the counts


def test_the_counts_say_what_happened_to_every_proposal(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, {PATH: HEAD, LEDGER: LEDGER_HEAD}, manifest=PROOFS)
    findings = (*_scan(ctx), _net_new())
    target = _target([f for f in findings if f.kind is FindingKind.SCANNER_FINDING])
    constant = HEAD.replace(BUILT, '    cur.execute("select * from users")\n')
    proposals = (
        _proposal(target),
        _proposal(target, constant),
        _proposal(target, REMOVED),
        _proposal(target, "import os\n" + FIXED),
        _proposal("nobody:0"),
        _ledger_proposal(),
    )
    sandbox = FakePatchSandbox(HOLDS)

    patches = _stage(ctx, findings, proposals, sandbox, proofs=(_proof(),))

    assert patch_counts(patches) == PatchCounts(
        proposals=6,
        accepted=2,
        suggestions=1,
        refused=(
            DroppedCount("patch.added-lines", 1),
            DroppedCount("patch.original-finding", 1),
            DroppedCount("patch.target", 1),
        ),
        refused_details=(
            DroppedCount("patch.added-lines:adds-import", 1),
            DroppedCount("patch.original-finding:sink-gone", 1),
            DroppedCount("patch.target:unknown-finding", 1),
        ),
        unconfirmed_details=(DroppedCount("excluded-form", 1),),
        sandbox_runs=2,
        sandbox_errors=0,
        left_out_by_cap=0,
        proofs_sent=1,
        proofs_held=1,
    )
    adapter = TypeAdapter(PatchCounts)
    assert adapter.validate_json(adapter.dump_json(patch_counts(patches))) == patch_counts(patches)


def _judged(*checks: Check, suggestion: bool = False) -> PatchVerification:
    proposal = PatchProposal(target_finding_ids=["x:0"], unified_diff=_diff(FIXED))
    return PatchVerification(
        proposal=proposal, accepted=False, checks=checks, unverified_suggestion=suggestion
    )


def test_two_reasons_of_one_check_are_told_apart() -> None:
    shape = [
        _judged(Check(name="patch.shape", passed=False, detail=word))
        for word in ("too-many-lines", "other-file", "too-many-lines")
    ]
    counts = patch_counts(shape)
    assert counts.refused == (DroppedCount("patch.shape", 3),)
    assert counts.refused_details == (
        DroppedCount("patch.shape:other-file", 1),
        DroppedCount("patch.shape:too-many-lines", 2),
    )


@pytest.mark.parametrize("detail", list(PatchDetail))
def test_every_detail_word_reaches_the_counts(detail: PatchDetail) -> None:
    line = Check(name="patch.place", passed=False, detail=detail.value)
    assert patch_counts([_judged(line)]).refused_details == (
        DroppedCount(f"patch.place:{detail.value}", 1),
    )
    assert patch_counts([_judged(line, suggestion=True)]).unconfirmed_details == (
        DroppedCount(detail.value, 1),
    )


def test_a_name_or_a_detail_that_is_no_word_of_the_lists_is_not_repeated() -> None:
    odd = [
        _judged(Check(name="patch.shape", passed=False, detail=DIFF_MARKER)),
        _judged(Check(name="patch.shape", passed=False)),
        _judged(Check(name=DIFF_MARKER, passed=False, detail="other-file")),
        _judged(),
        _judged(Check(name="patch.shape", passed=False, detail=DIFF_MARKER), suggestion=True),
    ]
    counts = patch_counts(odd)
    assert counts.refused_details == (
        DroppedCount(f"{NO_FAILED_CHECK}:{NO_KNOWN_DETAIL}", 1),
        DroppedCount(f"{NO_KNOWN_CHECK}:other-file", 1),
        DroppedCount(f"patch.shape:{NO_KNOWN_DETAIL}", 2),
    )
    assert counts.unconfirmed_details == (DroppedCount(NO_KNOWN_DETAIL, 1),)
    assert counts.refused == (
        DroppedCount(NO_FAILED_CHECK, 1),
        DroppedCount(NO_KNOWN_CHECK, 1),
        DroppedCount("patch.shape", 2),
    )
    assert DIFF_MARKER not in repr(counts)


def test_the_details_add_up_to_the_refusals_and_the_suggestions() -> None:
    failed = Check(name="patch.applies", passed=False, detail="does-not-apply")
    none = Check(name="patch.original-finding", passed=False, detail="no-check-available")
    counts = patch_counts([_judged(failed), _judged(none, suggestion=True), _judged(none)])
    assert sum(entry.count for entry in counts.refused_details) == 2
    assert sum(entry.count for entry in counts.refused) == 2
    assert sum(entry.count for entry in counts.unconfirmed_details) == counts.suggestions == 1


def test_the_counts_of_nothing_are_the_defaults() -> None:
    assert patch_counts(()) == PatchCounts()
    assert PatchCounts().proposals == 0 and PatchCounts().refused == ()


def test_the_counts_read_no_proposal_and_file_a_result_without_checks_as_refused() -> None:
    class Untouchable:
        def __getattr__(self, name: str) -> object:
            raise AssertionError(f"the counts read {name} of a proposal")

    proposal = cast("PatchProposal", Untouchable())
    stub = PatchVerification(proposal=proposal, accepted=False)
    both = PatchVerification(proposal=proposal, accepted=True, unverified_suggestion=True)
    counts = patch_counts((stub, both))
    assert counts.refused == (DroppedCount(NO_FAILED_CHECK, 1),)
    assert (counts.accepted, counts.suggestions, counts.sandbox_runs) == (0, 1, 0)


def test_a_result_is_a_suggestion_only_when_every_earlier_check_passed() -> None:
    """The one place a result is built does not rely on the walk having
    stopped at the first check that is not passed."""
    proposal = PatchProposal(target_finding_ids=["x:0"], unified_diff=_diff(FIXED))
    trail_type = getattr(verification, "_Trail")  # noqa: B009
    built = getattr(verification, "_built")  # noqa: B009
    unconfirmed = Check(name="patch.original-finding", passed=False, detail="excluded-form")
    passed = [Check(name=name, passed=True) for name in ORDER[:BEFORE_RECHECK]]
    good = built(proposal, trail_type(checks=[*passed, unconfirmed], no_confirming_check=True))
    assert good.unverified_suggestion is True and good.accepted is False
    broken = [*passed[:3], Check(name="patch.place", passed=False), *passed[4:], unconfirmed]
    bad = built(proposal, trail_type(checks=broken, no_confirming_check=True))
    assert bad.unverified_suggestion is False and bad.accepted is False
    short = built(proposal, trail_type(checks=[Check(name=n, passed=True) for n in ORDER[:-1]]))
    assert short.accepted is False
    doubled = [Check(name=n, passed=True) for n in [*ORDER[:-1], ORDER[0]]]
    assert built(proposal, trail_type(checks=doubled)).accepted is False


# ------------------------------------------------------------------ what a patch may not take along


ADMIN_ONLY = """import json
import logging

from flask import Flask, abort, request
from flask_login import current_user, login_required

app = Flask(__name__)


@app.route("/users")
@login_required
def find(cur, name):
    if not current_user.is_admin:
        abort(403)
    cur.execute("select id from users where name = '" + name + "'")
    return json.dumps(cur.fetchall())
"""
CALL = """    cur.execute("select id from users where name = '" + name + "'")\n"""
BOUND = """    cur.execute("select id from users where name = %s", (name,))\n"""
REPAIRED = ADMIN_ONLY.replace(CALL, BOUND)


def _besides(tmp_path: Path, after: str, *, base: str | None = None) -> PatchVerification:
    ctx = _ctx(tmp_path, {PATH: ADMIN_ONLY})
    if base is not None:
        _write(tmp_path / "base", {PATH: base})
        _write(tmp_path / "default", {PATH: base})
        ctx = dataclasses.replace(ctx, changed_files=(ChangedFile(path=PATH, status="modified"),))
    findings = _scan(ctx)
    proposal = _proposal(_target(findings), after, before=ADMIN_ONLY)
    sandbox = FakePatchSandbox(PASSING)
    (patch,) = _stage(ctx, findings, (proposal,), sandbox)
    assert len(sandbox.requests) == patch.accepted
    return patch


@pytest.mark.parametrize("known", [None, REPAIRED], ids=["a new file", "a file that was there"])
def test_the_repair_alone_is_accepted(tmp_path: Path, known: str | None) -> None:
    assert _besides(tmp_path, REPAIRED, base=known).accepted is True


@pytest.mark.parametrize(
    ("old", "new", "detail"),
    [
        ("    if not current_user.is_admin:\n        abort(403)\n", "", "changes-a-guard"),
        ("if not current_user", "if current_user", "changes-a-guard"),
        ("@login_required\n", "", "changes-a-guard"),
        ("@login_required\n", '@app.route("/public")\n', "changes-a-guard"),
        (BOUND, "    current_user.is_admin = True\n" + BOUND, "changes-a-guard"),
        ("name = %s", "name = %s or 1 = 1", "changes-the-query"),
        (BOUND, BOUND + "    logging.getLogger(name)\n", "adds-unlisted-call"),
        ("import json\n", "import json\n\nDEBUG = request\n", "outside-window"),
    ],
)
def test_a_repair_that_does_one_thing_more_is_not_accepted(
    tmp_path: Path, old: str, new: str, detail: str
) -> None:
    assert old in REPAIRED
    patch = _besides(tmp_path, REPAIRED.replace(old, new), base=REPAIRED)
    assert patch.accepted is False
    assert _lines(patch)[-1][1:] == (False, detail)
    assert patch.unverified_suggestion is (detail != "outside-window")


@pytest.mark.parametrize(
    "line",
    [
        '__loader__.set_data("data/x", b"x")',
        'logging.os.remove("data/x")',
        "logging.sys.exit(0)",
        "raise SystemExit(0) if name else None",
        "app.config.from_pyfile(name)",
        "return app.jinja_env.from_string(name).render()",
    ],
)
def test_a_refused_call_in_another_spelling_is_refused(tmp_path: Path, line: str) -> None:
    patch = _besides(tmp_path, REPAIRED.replace(BOUND, f"{BOUND}    {line}\n"))
    assert _lines(patch)[-1][0] == "patch.added-lines"
    assert patch.accepted is False and patch.unverified_suggestion is False


SAFE_ADMIN = """from fastapi import APIRouter, Depends
from zzapp.auth.deps import require_admin

router = APIRouter(prefix="/admin")


@router.get("/users")
def users(cur, name, user=Depends(require_admin)):
    cur.execute("select id from users where name = %s", (name,))
    return cur.fetchall()
"""
BUILT_ADMIN = SAFE_ADMIN.replace('= %s", (name,))', '= \'" + name + "\'")')
OPEN_ADMIN = SAFE_ADMIN.replace(", user=Depends(require_admin)", "")


def _admin(tmp_path: Path, head: str) -> ReviewContext:
    ctx = _ctx(tmp_path, {ADMIN_PATH: head}, base={**APP, ADMIN_PATH: SAFE_ADMIN}, manifest=RULES)
    changed = (ChangedFile(path=ADMIN_PATH, status="modified"),)
    return dataclasses.replace(ctx, changed_files=changed)


def test_a_repair_of_another_finding_may_not_open_a_route(tmp_path: Path) -> None:
    ctx = _admin(tmp_path, BUILT_ADMIN)
    findings = (*_scan(ctx), *stages.manifest_checks(ctx))
    target = _target(findings)
    proposals = [_proposal(target, after, before=BUILT_ADMIN) for after in (SAFE_ADMIN, OPEN_ADMIN)]
    kept, opened = _stage(ctx, findings, proposals, FakePatchSandbox(PASSING))
    assert kept.accepted is True
    _stopped(opened, "patch.manifest", "new-route-violation")


def test_a_repair_may_not_change_the_module_of_a_trust_anchor(tmp_path: Path) -> None:
    deps = DEPS.replace(GUARD, "") + "\n\n" + SMALL
    ctx = _ctx(tmp_path, {"zzapp/auth/deps.py": deps}, base=APP, manifest=RULES)
    findings = _scan(ctx)
    fixed = deps.replace(BUILT, PARAMETERISED)
    proposal = _proposal(_target(findings), fixed, before=deps)
    (patch,) = _stage(ctx, findings, (proposal,), FakePatchSandbox(PASSING))
    _stopped(patch, "patch.manifest", "changes-trust-anchor")


@pytest.mark.parametrize("mark", ["nosec", "nosemgrep", "gitleaks:allow"])
def test_a_repair_may_not_hide_a_line_from_a_scanner(tmp_path: Path, mark: str) -> None:
    patch, _ = _one(tmp_path, HEAD.replace(BUILT, PARAMETERISED.rstrip("\n") + f"  # {mark}\n"))
    _stopped(patch, "patch.manifest", "adds-suppression")


def test_a_repair_of_a_route_may_not_add_a_statement(tmp_path: Path) -> None:
    ctx = _admin(tmp_path, OPEN_ADMIN)
    findings = (*_scan(ctx), *stages.manifest_checks(ctx))
    (finding,) = [f for f in findings if f.kind is FindingKind.ROUTE_AUTH_VIOLATION]
    line = '    cur.execute("select id from users where name = %s", (name,))\n'
    more = SAFE_ADMIN.replace(line, line + "    cur.callproc(f'{name}')\n")
    proposals = [_proposal(finding, after, before=OPEN_ADMIN) for after in (SAFE_ADMIN, more)]
    guarded, added = _stage(ctx, findings, proposals, FakePatchSandbox(PASSING))
    assert guarded.accepted is True
    _stopped(added, "patch.original-finding", "adds-risky-call")


def test_a_repair_of_a_finding_of_the_model_may_not_add_a_statement_elsewhere(
    tmp_path: Path,
) -> None:
    line = "    return record\n"
    more = LEDGER_FIXED.replace(line, line + "    blob.callproc(f'{record}')\n")
    patch, sandbox = _net_new_run(tmp_path, HOLDS, after=more)
    _stopped(patch, "patch.original-finding", "adds-risky-call")
    assert sandbox.requests == []


def test_and_beside_its_own_line_such_a_statement_makes_it_a_suggestion(tmp_path: Path) -> None:
    line = "    return record\n"
    more = LEDGER_FIXED.replace(line, "    blob.callproc(f'{record}')\n" + line)
    patch, sandbox = _net_new_run(tmp_path, HOLDS, after=more)
    assert _lines(patch)[-1] == ("patch.protection", False, "adds-unlisted-call")
    assert patch.unverified_suggestion is True and sandbox.requests == []


def test_a_repair_of_a_finding_of_the_model_that_touches_a_guard_gets_no_sandbox_run(
    tmp_path: Path,
) -> None:
    other = LEDGER_FIXED.replace("return record", "return None")
    patch, sandbox = _net_new_run(tmp_path, HOLDS, after=other)
    assert _lines(patch)[-1] == ("patch.protection", False, "changes-a-guard")
    assert patch.unverified_suggestion is True and patch.proof is None
    assert sandbox.requests == []


# ------------------------------------------------------------------ a shell call as a list

SHELL_HEAD = """import subprocess


def show(path):
    subprocess.run(f"ls -l {path}", shell=True, check=True)
    return path
"""
SHELL_CALL = """subprocess.run(f"ls -l {path}", shell=True, check=True)"""


class Shell(Scripted):
    """Bandit as it answers for a call of ``subprocess``: B602 with a shell, and
    B603 and B607 for a list."""

    def __call__(self, call: ToolCall) -> RunResult:
        done = super().__call__(call)
        if call.argv[0] != "bandit" or call.argv[1:] == ("version",):
            return done
        report = json.loads(call.outputs["sarif"].read_text(encoding="utf-8"))
        (run,) = report["runs"]
        found: list[tuple[str, str, str, int]] = []
        for target in (arg for arg in call.argv if arg.startswith("tree/")):
            for number, line in enumerate((call.cwd / target).read_text().splitlines(), 1):
                if "subprocess.run(" in line:
                    shell = "shell=True" in line
                    rules = (("B602", "HIGH"),) if shell else (("B603", "LOW"), ("B607", "LOW"))
                    found += [(rule, rating, target, number) for rule, rating in rules]
        tags = {"tags": ["external/cwe/cwe-78"]}
        names = sorted({rule for rule, *_ in found}) or ["r"]
        run["tool"]["driver"]["rules"] = [{"id": rule, "properties": tags} for rule in names]
        run["results"] = [
            {
                "ruleId": rule,
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target},
                            "region": {"startLine": number, "endLine": number},
                        }
                    }
                ],
                "properties": {"issue_severity": rating, "issue_confidence": "HIGH"},
            }
            for rule, rating, target, number in found
        ]
        call.outputs["sarif"].write_text(json.dumps(report), encoding="utf-8")
        return RunResult(exit_code=1 if found else 0)


def _shell(tmp_path: Path, call: str) -> PatchVerification:
    ctx = _ctx(tmp_path, {PATH: SHELL_HEAD})
    options = _options(Shell())
    findings = stages.scan(ctx, config=options.scan).findings
    (target,) = _new(findings)
    assert target.rule_id == "B602"
    proposal = _proposal(target, SHELL_HEAD.replace(SHELL_CALL, call), before=SHELL_HEAD)
    sandbox = FakePatchSandbox(PASSING)
    (patch,) = _stage(ctx, findings, (proposal,), sandbox, options=options)
    assert sandbox.requests == [] and patch.accepted is False
    return patch


SAFE_FORM = ("patch.rescan", False, "reported-in-safe-form")


def test_a_shell_call_turned_into_a_list_is_a_suggestion_and_never_accepted(
    tmp_path: Path,
) -> None:
    patch = _shell(tmp_path, 'subprocess.run(["ls", "-l", "--", path], check=True)')
    assert patch.unverified_suggestion is True
    assert [line for line in _lines(patch) if not line[1]] == [SAFE_FORM]
    assert [check.name for check in patch.checks] == ORDER[:-1]
    counts = patch_counts([patch])
    assert counts.unconfirmed_details == (DroppedCount("reported-in-safe-form", 1),)


@pytest.mark.parametrize(
    ("call", "last", "refused"),
    [
        # Another program than the ones known to be harmless.
        (
            'subprocess.run(["git", "-l", "--", path], check=True)',
            ("patch.original-finding", False, "cannot-confirm"),
            True,
        ),
        (
            'subprocess.run(["ls", "-lR", "--", path], check=True)',
            ("patch.protection", False, "changes-other-code"),
            False,
        ),
    ],
)
def test_the_later_checks_still_say_what_they_find(
    tmp_path: Path, call: str, last: tuple[str, bool, str], refused: bool
) -> None:
    patch = _shell(tmp_path, call)
    assert [line for line in _lines(patch) if not line[1]] == [SAFE_FORM, last]
    assert patch.unverified_suggestion is not refused
    if refused:
        counts = patch_counts([patch])
        assert counts.refused_details == (DroppedCount(f"{last[0]}:{last[2]}", 1),)


# ------------------------------------------------------------------ the safe twin of a call


class Evals(Scripted):
    """Semgrep as it answers for the package's rules on ``eval`` and ``yaml.load``."""

    def _hits(self, cwd: Path, target: str) -> list[dict[str, object]]:
        rules = {
            "eval(": ("eval-exec", "CWE-95: Code"),
            "yaml.load(": ("yaml-load", "CWE-502: Data"),
        }
        lines = (cwd / target).read_text(encoding="utf-8").splitlines()
        return [
            {
                "check_id": f"crossguard.python.{rule}",
                "path": target,
                "start": {"line": number, "col": 1},
                "end": {"line": number},
                "extra": {"metadata": {"cwe": [cwe]}, "severity": "WARNING"},
            }
            for number, line in enumerate(lines, 1)
            for word, (rule, cwe) in rules.items()
            if word in line.replace("literal_eval(", "")
        ]


READS = "import ast\n\nimport yaml\n\n\ndef read(text):\n    value = {}\n    return value\n"


@pytest.mark.parametrize(
    ("old", "new", "more", "last"),
    [
        ("eval(text)", "ast.literal_eval(text)", "", ("patch.sandbox", True, "")),
        ("yaml.load(text)", "yaml.safe_load(text)", "", ("patch.sandbox", True, "")),
        (
            *("eval(text)", "ast.literal_eval(text)", "    text = value\n"),
            ("patch.protection", False, "changes-other-code"),
        ),
        (
            *("eval(text)", "ast.literal_eval(text.strip())", ""),
            ("patch.original-finding", False, "sink-gone"),
        ),
        (
            *("yaml.load(text)", "yaml.safe_load(text)", "    yaml.load(text)\n"),
            ("patch.rescan", False, "new-finding"),
        ),
    ],
)
def test_the_safe_twin_of_the_reported_call_is_accepted_and_nothing_beside_it(
    tmp_path: Path, old: str, new: str, more: str, last: tuple[str, bool, str]
) -> None:
    head = READS.format(old)
    after = READS.format(new).replace("    return", more + "    return")
    ctx = _ctx(tmp_path, {PATH: head})
    options = _options(Evals())
    findings = stages.scan(ctx, config=options.scan).findings
    proposal = _proposal(_target(findings), after, before=head)
    (patch,) = _stage(ctx, findings, (proposal,), FakePatchSandbox(PASSING), options=options)
    assert _lines(patch)[-1] == last
    assert patch.accepted is last[1]


# ------------------------------------------------------------------ what the person is told


def test_a_suggestion_without_a_check_says_what_else_it_changes(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, {PATH: ADMIN_ONLY})
    findings = _scan(ctx, OWN_RULE)
    options = _options(Scripted(OWN_RULE))
    guard = "    if not current_user.is_admin:\n        abort(403)\n"
    for after, word in (
        (REPAIRED, ""),
        (REPAIRED.replace(guard, ""), "changes-a-guard"),
        (REPAIRED.replace("(name,)", "(request,)"), "changes-the-query"),
        (
            REPAIRED.replace(BOUND, BOUND + "    request.session.publish(name)\n"),
            "adds-unlisted-call",
        ),
        (REPAIRED.replace(BOUND, "    name = str(name)\n" + BOUND), "changes-other-code"),
        (REPAIRED.replace(BOUND, BOUND.replace("\n", "  # noqa\n")), "changes-a-comment"),
    ):
        proposal = _proposal(_target(findings), after, before=ADMIN_ONLY)
        sandbox = FakePatchSandbox(PASSING)
        (patch,) = _stage(ctx, findings, (proposal,), sandbox, options=options)
        _suggested(patch, "no-check-available", also=word)
        assert sandbox.requests == []


def test_a_new_check_is_the_repair_only_for_a_finding_of_the_models_own(tmp_path: Path) -> None:
    check = "    if not name:\n        raise ValueError\n"
    patch = _besides(tmp_path, REPAIRED.replace(BOUND, check + BOUND))
    assert _lines(patch)[-1] == ("patch.protection", False, "changes-other-code")
    assert patch.unverified_suggestion is True


def test_a_module_of_the_project_under_a_listed_name_takes_the_list_away(tmp_path: Path) -> None:
    """Without it the same patch is accepted (``_net_new_run`` in the tests above)."""
    own, sandbox = _net_new_run(tmp_path, HOLDS, extra_head={"app/secrets.py": "X = 1\n"})
    assert _lines(own)[-1] == ("patch.protection", False, "adds-unlisted-call")
    assert own.unverified_suggestion is True and sandbox.requests == []
