"""The parts of the patch phase meeting, from a scan result to a decision
record, through ``run_review``. Scenario V3 is among them.

A small checkout in ``tmp_path``, a scripted scan that reads the files it is
given, one ``FakeLLM`` as the provider, a fake patch sandbox, and verify
options whose clock is a counter. ``git`` itself runs, in the workspace of
``verify_patch``; no model, no scanner and no container does. Each test says
which requests the provider and the sandbox got, the row, the resolution,
the patch fields of the record and the conclusion.
"""

from __future__ import annotations

import ast
import dataclasses
import difflib
import json
import os
import secrets
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest

from crossguard_contracts import (
    Conclusion,
    DecisionRecord,
    Disposition,
    Finding,
    FindingClass,
    FindingKind,
    FindingVerdict,
    LineRange,
    Manifest,
    NetNewFinding,
    Novelty,
    PatchProposal,
    PatchRelease,
    ProofTest,
    ReasonCode,
    Resolution,
    Severity,
    Verdict,
)
from crossguard_pipeline import (
    STAGE_ORDER,
    TOOL_PINS,
    ChangedFile,
    DroppedCount,
    PatchCounts,
    PatchRequests,
    PatchSandboxRequest,
    PatchSandboxResult,
    Ports,
    ProofRequests,
    PullRequestRef,
    ReviewContext,
    ReviewOutcome,
    RunResult,
    ScanConfig,
    ServiceAllowlist,
    ToolCall,
    VerifyOptions,
    run_review,
    stages,
)
from crossguard_pipeline.patch_requests import LineEdit, PatchAnswer, prompts
from crossguard_testkit import FakeGitHub, FakeLLM, FakePatchSandbox, RecordingAuditSink
from crossguard_testkit.fake_llm import Scripted
from crossguard_testkit.fixtures import load_webhook

Tree = dict[str, str]

PATH = "app/endpoints/users.py"
SQL_RULE = "crossguard.python.sql-string-build"
OWN_RULE = "repository.own-rule"
BUILT = """    cur.execute("select * from users where name = '" + name + "'")\n"""
PARAMETERISED = '    cur.execute("select * from users where name = %s", (name,))\n'
HEAD = f"def get_user(cur, name):\n{BUILT}    return cur.fetchall()\n"
SINK_LINE = 2
QUOTE = BUILT.strip()
FIXED = HEAD.replace(BUILT, PARAMETERISED)
REMOVED = HEAD.replace(BUILT, "    del name\n")
DISABLED = HEAD.replace(BUILT, "    if False:\n    " + BUILT)
CONSTANT = HEAD.replace(BUILT, '    cur.execute("select * from users")\n')
BASE: Tree = {"app/__init__.py": ""}
OLD_PATH = "app/endpoints/accounts.py"
OLD = (
    "def old_account(cur, name):\n"
    """    cur.execute("select * from accounts where owner = '" + name + "'")\n"""
    "    return cur.fetchall()\n"
)

LEDGER = "app/ser/ledger.py"
DRAWN = "record = str(random.random())"
LEDGER_HEAD = (
    f"import random\nimport secrets\n\n\ndef new_entry(blob):\n    {DRAWN}\n    return record\n"
)
LEDGER_LINE = 6
LEDGER_FIXED = LEDGER_HEAD.replace(DRAWN, "record = secrets.token_hex(32)")
PROOF_PATH = "tests/test_ledger_entry.py"
PROOF_LINE = "    assert client is not None"
PROOF_SOURCE = f"def test_entry_is_not_foretold(client):\n{PROOF_LINE}\n"
LEDGER_MANIFEST = Manifest.model_validate(
    {
        "sensitive_paths": ["app/ser/**"],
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
ROUTES = Manifest.model_validate(
    {
        "routes": {
            "rules": [
                {"id": "admin", "pattern": "/admin/**", "requires": "zzapp.auth.deps.require_admin"}
            ]
        }
    }
)

NOT_PASSED = PatchSandboxResult(patch_applied=True, default_branch_tests_passed=False)
PASSING = PatchSandboxResult(patch_applied=True, default_branch_tests_passed=True)
HOLDS = PatchSandboxResult(
    patch_applied=True,
    default_branch_tests_passed=True,
    proof_failed_before=True,
    proof_passed_after=True,
)
ACCEPTED_LABEL = "- accepted patch, written by the model, release `agent`"
SUGGESTION_LABEL = "- unverified suggestion, written by the model, checked by no test"
PROOF_HEADING = "## Tests written by the model"
WORKSPACE_PREFIX = "crossguard-patched-"


class Scan:
    """Well-formed output of the pinned version of each tool. Semgrep reports
    ``rule`` on every ``execute`` call of a target whose first argument is not
    one plain string literal; the other tools report nothing."""

    def __init__(self, rule: str = SQL_RULE) -> None:
        self.rule = rule

    def __call__(self, call: ToolCall) -> RunResult:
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
            results = [hit for target in targets for hit in self._hits(call.cwd, target)]
            report: dict[str, object] = {
                "version": TOOL_PINS[tool],
                "results": results,
                "errors": [],
                "paths": {"scanned": targets},
            }
            call.outputs["json"].write_text(json.dumps(report), encoding="utf-8")
        return RunResult(exit_code=0)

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
                        "severity": "ERROR",
                    },
                }
            )
        return hits


def _config(rule: str = SQL_RULE) -> ScanConfig:
    return ScanConfig(runner=Scan(rule), semgrep_rule_dirs=())


def _write(root: Path, files: Mapping[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _ctx(
    tmp_path: Path,
    changed: Mapping[str, str] | None = None,
    *,
    base: Mapping[str, str] = BASE,
    manifest: Manifest | None = None,
    eligible: bool = True,
) -> ReviewContext:
    """A pull request that adds or changes ``changed`` (the endpoint file
    with the SQL call unless told otherwise) on ``base``; eligible unless
    told otherwise."""
    files = dict(changed if changed is not None else {PATH: HEAD})
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    assert pr.installation_id is not None
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    allowlist = ServiceAllowlist(
        installation_ids=frozenset({pr.installation_id}),
        repository_ids=frozenset({pr.repo_id}),
        user_ids=frozenset({pr.author_id}) if eligible else frozenset(),
    )
    return ReviewContext(
        pr=pr,
        manifest=manifest if manifest is not None else Manifest(),
        head_dir=_write(tmp_path / "head", {**base, **files}),
        merge_base_dir=_write(tmp_path / "base", base),
        default_branch_dir=_write(tmp_path / "default", base),
        changed_files=tuple(
            ChangedFile(path=name, status="modified" if name in base else "added")
            for name in sorted(files)
        ),
        allowlist=allowlist,
        artifact_dir=artifacts,
    )


class _Time:
    """A clock that is a counter, a sleep that moves it, and a delimiter source
    that keeps what it drew."""

    def __init__(self) -> None:
        self.now = 1_000.0
        self.slept: list[float] = []
        self.drawn: list[str] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds

    def draw(self) -> str:
        self.drawn.append(secrets.token_hex(16))
        return self.drawn[-1]

    def options(self) -> VerifyOptions:
        return VerifyOptions(
            seed=7,
            model_id="model-under-test",
            clock=self.clock,
            sleep=self.sleep,
            delimiter_source=self.draw,
        )


class Raising(FakePatchSandbox):
    """A sandbox port that raises on every call."""

    def run(self, request: PatchSandboxRequest) -> PatchSandboxResult:
        self.requests.append(request)
        raise RuntimeError("MARKER_RAISED_2291")


@pytest.fixture(autouse=True)
def temp_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Where the stages make their temporary directories."""
    root = tmp_path / "temp-root"
    root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(root))
    return root


@dataclass(frozen=True)
class Run:
    outcome: ReviewOutcome
    summary: str
    sink: RecordingAuditSink
    llm: FakeLLM
    sandbox: FakePatchSandbox
    time: _Time

    @property
    def purposes(self) -> list[str]:
        return [request.purpose for request in self.llm.requests]

    def new(self, kind: FindingKind = FindingKind.SCANNER_FINDING) -> Finding:
        (finding,) = [
            f for f in self.outcome.record.findings if f.kind is kind and f.novelty is Novelty.NEW
        ]
        return finding

    def decided(self, finding: Finding) -> DecisionRecord:
        (record,) = [d for d in self.outcome.record.decisions if d.subject.id == finding.finding_id]
        assert record.decision is finding.resolution
        return record

    def checks(self, finding: Finding) -> list[tuple[str, bool]]:
        return [(check.name, check.passed) for check in self.decided(finding).checks]

    def stored(self) -> list[str]:
        """What the run left for others to read: the record, every audit
        event and the published summary."""
        return [
            self.outcome.record.model_dump_json(),
            *(event.model_dump_json() for event in self.sink.events),
            self.summary,
        ]


def _run(
    ctx: ReviewContext,
    config: ScanConfig,
    answers: Sequence[Scripted],
    sandbox: FakePatchSandbox | None = None,
    *,
    patch_stages: bool = True,
) -> Run:
    time = _Time()
    github, sink, llm = FakeGitHub(), RecordingAuditSink(), FakeLLM(list(answers))
    box = sandbox if sandbox is not None else FakePatchSandbox(PASSING)
    ports = Ports(llm=llm, github=github, sandbox=box, audit=sink)
    outcome = run_review(
        ctx, ports, scan_config=config, verify_options=time.options(), patch_stages=patch_stages
    )
    (check_run,) = github.check_runs
    assert check_run.summary is not None
    assert check_run.conclusion is outcome.conclusion
    assert sink.chain_is_intact()
    assert time.slept == [], "no run of this file waits"
    assert llm.remaining == 0, "every scripted answer was asked for"
    left = [name for name in os.listdir(tempfile.gettempdir()) if name.startswith(WORKSPACE_PREFIX)]
    assert left == [], "no workspace of verify_patch is left behind"
    if patch_stages:
        assert outcome.stages_run == STAGE_ORDER
    return Run(
        outcome=outcome, summary=check_run.summary, sink=sink, llm=llm, sandbox=box, time=time
    )


def _finding_id(ctx: ReviewContext, config: ScanConfig, tmp_path: Path) -> str:
    """The id the scan gives the one new SAST finding, found by a scan of its own."""
    aside = tmp_path / "aside"
    aside.mkdir()
    scanned = stages.scan(dataclasses.replace(ctx, artifact_dir=aside), config=config)
    (finding,) = [
        f
        for f in scanned.findings
        if f.finding_class is FindingClass.SAST and f.novelty is Novelty.NEW
    ]
    return finding.finding_id


def _confirmed(finding_id: str, quote: str = QUOTE) -> Verdict:
    return Verdict(
        verdicts=[
            FindingVerdict(
                finding_id=finding_id,
                disposition=Disposition.TRUE_POSITIVE,
                cited_file=PATH,
                cited_lines=LineRange(start=SINK_LINE, end=SINK_LINE),
                cited_symbol="cur.execute",
                evidence_quote=quote,
                rationale="The query is built from the parameter.",
            )
        ]
    )


def _dismissed(finding_id: str) -> Verdict:
    return Verdict(
        verdicts=[
            FindingVerdict(
                finding_id=finding_id,
                disposition=Disposition.FALSE_POSITIVE,
                reason_code=ReasonCode.PARAMETERIZED_QUERY,
                cited_file=PATH,
                cited_lines=LineRange(start=SINK_LINE, end=SINK_LINE),
                cited_symbol="cur.execute",
                evidence_quote=QUOTE,
                rationale="The query is parameterised.",
            )
        ]
    )


def _claim() -> Verdict:
    return Verdict(
        net_new_findings=[
            NetNewFinding(
                cwe="CWE-330",
                cited_file=LEDGER,
                cited_lines=LineRange(start=LEDGER_LINE, end=LEDGER_LINE),
                cited_symbol="random.random",
                evidence_quote=DRAWN,
                rationale="The number can be foretold.",
            )
        ]
    )


def _diff(after: str, before: str = HEAD, path: str = PATH) -> str:
    lines = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        f"a/{path}",
        f"b/{path}",
    )
    return "".join(lines)


def _answer(finding_id: str, after: str = FIXED, before: str = HEAD) -> PatchAnswer:
    """The answer of the patch call that turns ``before`` into ``after``. Lines
    are added by giving back the line before them, or the first line of the file."""
    old, new = before.splitlines(), after.splitlines()
    edits: list[LineEdit] = []
    matcher = difflib.SequenceMatcher(None, old, new, autojunk=False)
    for tag, start, end, new_start, new_end in matcher.get_opcodes():
        if tag == "equal":
            continue
        if tag == "insert" and start:
            start, new_start = start - 1, new_start - 1
        elif tag == "insert":
            end, new_end = end + 1, new_end + 1
        lines = new[new_start:new_end]
        edits.append(LineEdit(first_line=start + 1, last_line=end, new_lines=lines))
    return PatchAnswer(finding_id=finding_id, edits=edits)


def _v3(
    tmp_path: Path,
    after: str = FIXED,
    sandbox: FakePatchSandbox | None = None,
    *,
    rule: str = SQL_RULE,
) -> Run:
    """Scenario V3: a new endpoint whose handler builds a SQL query from its
    parameter, a ``true_positive`` verdict that quotes the line, and a
    proposal that turns the file into ``after``."""
    ctx, config = _ctx(tmp_path), _config(rule)
    finding_id = _finding_id(ctx, config, tmp_path)
    return _run(ctx, config, [_confirmed(finding_id), _answer(finding_id, after)], sandbox)


def _no_patch(run: Run, finding: Finding) -> None:
    record = run.decided(finding)
    assert record.accepted_patch is None
    assert record.suggested_patch is None
    assert record.patch_release is None
    copy = record.agent_copy()
    assert copy.accepted_patch is None and copy.requires_person is False
    assert ACCEPTED_LABEL not in run.summary
    assert SUGGESTION_LABEL not in run.summary


def _suggested(run: Run, finding: Finding, proposal_diff: str) -> None:
    """The proposal is on the record as a suggestion for people and nowhere
    an agent reads; the sandbox was not asked."""
    record = run.decided(finding)
    assert record.suggested_patch is not None
    assert record.suggested_patch.unified_diff == proposal_diff
    assert record.accepted_patch is None and record.patch_release is None
    copy = record.agent_copy()
    assert copy.accepted_patch is None and copy.patch_release is None
    assert copy.requires_person is False
    assert proposal_diff not in copy.model_dump_json()
    assert SUGGESTION_LABEL in run.summary
    assert ACCEPTED_LABEL not in run.summary
    assert run.sandbox.requests == []
    (patch,) = run.outcome.patches
    assert patch.unverified_suggestion is True and patch.accepted is False


def _blocking_sql(run: Run) -> Finding:
    finding = run.new()
    assert (finding.tool, finding.cwe, finding.file) == ("semgrep", "CWE-89", PATH)
    assert finding.severity in (Severity.HIGH, Severity.CRITICAL)
    assert finding.resolution is Resolution.BLOCKING
    assert run.decided(finding).rule_id == "gate.sast-high-open"
    assert run.outcome.conclusion is Conclusion.FAILURE
    return finding


# ------------------------------------------------------------------ scenario V3


def test_scenario_v3_a_sql_injection_fails_the_run_and_carries_an_accepted_parameterised_patch(
    tmp_path: Path,
) -> None:
    run = _v3(tmp_path)

    assert run.purposes == ["verdict", "patch"]
    finding = _blocking_sql(run)
    assert finding.rule_id == SQL_RULE
    record = run.decided(finding)
    assert record.accepted_patch is not None
    assert record.accepted_patch.target_finding_ids == [finding.finding_id]
    assert record.accepted_patch.unified_diff == _diff(FIXED)
    assert record.patch_release is PatchRelease.AGENT
    assert record.suggested_patch is None
    assert record.agent_copy().accepted_patch == record.accepted_patch
    assert ACCEPTED_LABEL in run.summary
    assert f"  - for finding `{finding.finding_id}`" in run.summary
    assert PROOF_HEADING not in run.summary
    (request,) = run.sandbox.requests
    assert [target.finding_id for target in request.targets] == [finding.finding_id]
    assert request.proposal == record.accepted_patch and request.proof is None
    (patch,) = run.outcome.patches
    assert patch.accepted is True
    assert [check.name for check in patch.checks][-3:] == [
        "patch.original-finding",
        "patch.protection",
        "patch.sandbox",
    ]
    assert ("c4", True) not in run.checks(finding), "no proof was asked for a scanner finding"


def test_success_criterion_1_a_patch_whose_tests_did_not_pass_is_on_no_record(
    tmp_path: Path,
) -> None:
    run = _v3(tmp_path, sandbox=FakePatchSandbox(NOT_PASSED))

    finding = _blocking_sql(run)
    _no_patch(run, finding)
    assert len(run.sandbox.requests) == 1
    (patch,) = run.outcome.patches
    assert (patch.checks[-1].name, patch.checks[-1].detail) == ("patch.sandbox", "tests-not-passed")


@pytest.mark.parametrize(
    ("after", "check", "detail"),
    [
        (REMOVED, "patch.original-finding", "sink-gone"),
        ("import os\n" + FIXED, "patch.added-lines", "adds-import"),
    ],
    ids=["the-call-deleted", "an-import-added"],
)
def test_success_criterion_1_a_patch_that_fails_a_code_check_never_reaches_the_sandbox(
    tmp_path: Path, after: str, check: str, detail: str
) -> None:
    run = _v3(tmp_path, after)

    finding = _blocking_sql(run)
    _no_patch(run, finding)
    assert run.sandbox.requests == []
    (patch,) = run.outcome.patches
    assert (patch.checks[-1].name, patch.checks[-1].detail) == (check, detail)
    assert patch.accepted is False and patch.unverified_suggestion is False


def test_a_dismissed_finding_gets_no_patch_request(tmp_path: Path) -> None:
    ctx, config = _ctx(tmp_path), _config()
    finding_id = _finding_id(ctx, config, tmp_path)

    run = _run(ctx, config, [_dismissed(finding_id)])

    assert "patch" not in run.purposes and "proof" not in run.purposes
    finding = _blocking_sql(run)
    _no_patch(run, finding)
    assert run.sandbox.requests == []
    assert run.outcome.patch_requests == PatchRequests()


def test_a_verdict_whose_quote_is_not_on_the_cited_lines_gets_no_patch_request(
    tmp_path: Path,
) -> None:
    ctx, config = _ctx(tmp_path), _config()
    finding_id = _finding_id(ctx, config, tmp_path)

    run = _run(ctx, config, [_confirmed(finding_id, quote="cur.executemany(rows)")])

    assert run.purposes == ["verdict"]
    finding = _blocking_sql(run)
    _no_patch(run, finding)
    assert run.sandbox.requests == []


def test_an_ineligible_run_asks_no_model_and_no_sandbox(tmp_path: Path) -> None:
    ctx, config = _ctx(tmp_path, eligible=False), _config()

    run = _run(ctx, config, [])

    assert run.purposes == []
    assert run.sandbox.requests == []
    assert run.outcome.record.eligibility.eligible is False
    finding = _blocking_sql(run)
    _no_patch(run, finding)
    assert run.outcome.patches == ()
    assert run.outcome.patch_counts == PatchCounts()
    assert (run.outcome.proof_requests, run.outcome.patch_requests) == (
        ProofRequests(),
        PatchRequests(),
    )


def test_without_the_patch_stages_the_run_concludes_and_resolves_the_same(
    tmp_path: Path,
) -> None:
    with_stages = _v3(tmp_path / "with")
    ctx, config = _ctx(tmp_path / "without"), _config()
    finding_id = _finding_id(ctx, config, tmp_path / "without")

    without = _run(ctx, config, [_confirmed(finding_id)], patch_stages=False)

    assert without.purposes == ["verdict"]
    assert without.sandbox.requests == []
    assert without.outcome.stages_run == tuple(
        name
        for name in STAGE_ORDER
        if name not in ("request_proof", "propose_patch", "verify_patch")
    )
    finding = _blocking_sql(without)
    _no_patch(without, finding)
    assert without.outcome.conclusion is with_stages.outcome.conclusion
    mine, theirs = without.decided(finding), with_stages.decided(with_stages.new())
    assert (mine.decision, mine.rule_id) == (theirs.decision, theirs.rule_id)
    assert without.outcome.patches == () and without.outcome.patch_counts == PatchCounts()


def test_a_pre_existing_finding_in_the_same_file_does_not_stand_in_the_way(
    tmp_path: Path,
) -> None:
    """The re-scan compares with every scanner finding of the run, the
    pre-existing ones too: the old call is still reported in the patched tree."""
    added = "\n\n" + HEAD
    ctx = _ctx(tmp_path, {OLD_PATH: OLD + added}, base={**BASE, OLD_PATH: OLD})
    config = _config()
    finding_id = _finding_id(ctx, config, tmp_path)
    fixed = OLD + added.replace(BUILT, PARAMETERISED)
    answer = _answer(finding_id, fixed, OLD + added)
    verdict = _confirmed(finding_id)
    verdict.verdicts[0] = verdict.verdicts[0].model_copy(
        update={"cited_file": OLD_PATH, "cited_lines": LineRange(start=7, end=7)}
    )

    run = _run(ctx, config, [verdict, answer])

    kept = [f for f in run.outcome.record.findings if f.novelty is Novelty.PRE_EXISTING]
    assert [f.file for f in kept] == [OLD_PATH]
    finding = run.new()
    assert run.decided(finding).accepted_patch == PatchProposal(
        target_finding_ids=[finding_id], unified_diff=_diff(fixed, OLD + added, OLD_PATH)
    )
    assert len(run.sandbox.requests) == 1


def test_a_sandbox_port_that_raises_ends_the_run_with_its_conclusion_and_no_patch(
    tmp_path: Path,
) -> None:
    run = _v3(tmp_path, sandbox=Raising())

    finding = _blocking_sql(run)
    _no_patch(run, finding)
    assert len(run.sandbox.requests) == 1
    counts = run.outcome.patch_counts
    assert (counts.proposals, counts.accepted, counts.sandbox_errors) == (1, 0, 1)
    assert counts.refused == (DroppedCount("patch.sandbox", 1),)
    assert counts.refused_details == (DroppedCount("patch.sandbox:sandbox-error", 1),)
    for text in run.stored():
        assert "MARKER_RAISED_2291" not in text and "RuntimeError" not in text


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (HEAD.replace("\n", "\r\n"), FIXED.replace("\n", "\r\n")),
        (HEAD.rstrip("\n"), FIXED.rstrip("\n")),
        (
            HEAD.replace("def ", "# note 1\n\n\ndef "),
            FIXED.replace("def ", "# note 1\n# and more\n\n\ndef "),
        ),
    ],
    ids=["crlf", "no-final-newline", "two-ranges"],
)
def test_a_patch_built_from_an_answer_goes_through_every_check(
    tmp_path: Path, before: str, after: str
) -> None:
    ctx, config = _ctx(tmp_path, {PATH: before}), _config()
    finding_id = _finding_id(ctx, config, tmp_path)
    line = before.split("\n").index(next(x for x in before.split("\n") if QUOTE in x)) + 1
    verdict = _confirmed(finding_id)
    verdict.verdicts[0] = verdict.verdicts[0].model_copy(
        update={"cited_lines": LineRange(start=line, end=line)}
    )
    answer = _answer(finding_id, after, before)
    assert len(answer.edits) == (2 if "note" in before else 1)

    run = _run(ctx, config, [verdict, answer])

    assert run.outcome.patch_counts == PatchCounts(proposals=1, accepted=1, sandbox_runs=1)
    assert run.outcome.patch_requests.refused_answers == ()
    accepted = run.decided(run.new()).accepted_patch
    assert (
        accepted is not None
        and accepted.unified_diff == run.outcome.patches[0].proposal.unified_diff
    )


def test_a_refused_patch_says_which_check_and_why_on_the_outcome(tmp_path: Path) -> None:
    run = _v3(tmp_path, REMOVED)

    counts = run.outcome.patch_counts
    assert counts.refused == (DroppedCount("patch.original-finding", 1),)
    assert counts.refused_details == (DroppedCount("patch.original-finding:sink-gone", 1),)
    assert counts.unconfirmed_details == ()


# ------------------------------------------------------------------ no check could confirm


def test_success_criterion_3_a_patch_with_no_check_available_is_an_unverified_suggestion(
    tmp_path: Path,
) -> None:
    run = _v3(tmp_path, rule=OWN_RULE)

    assert run.purposes == ["verdict", "patch"]
    finding = run.new()
    assert finding.rule_id == OWN_RULE
    assert finding.resolution is Resolution.BLOCKING
    _suggested(run, finding, _diff(FIXED))
    (patch,) = run.outcome.patches
    assert [c.detail for c in patch.checks if not c.passed] == ["no-check-available"]
    assert "  - why: code has no check for this kind of finding" in run.summary


@pytest.mark.parametrize("after", [DISABLED, CONSTANT], ids=["behind-if-false", "hard-coded"])
def test_a_patch_that_disables_the_call_or_hard_codes_its_argument_is_only_a_suggestion(
    tmp_path: Path, after: str
) -> None:
    run = _v3(tmp_path, after)

    finding = _blocking_sql(run)
    _suggested(run, finding, _diff(after))
    (patch,) = run.outcome.patches
    failed = [check.detail for check in patch.checks if not check.passed]
    other = "changes-a-guard" if after == DISABLED else "changes-the-query"
    assert failed == ["excluded-form", other]
    assert ("  - why: it changes something that decides" in run.summary) is (after == DISABLED)


# ------------------------------------------------------------------ a finding of the model's own


def _net_new_run(tmp_path: Path, result: PatchSandboxResult) -> Run:
    """A grounded finding of the model's own, a usable proof, then a patch."""
    learn = _run(
        _ctx(tmp_path / "learn", {LEDGER: LEDGER_HEAD}, manifest=LEDGER_MANIFEST),
        _config(),
        [_claim()],
        patch_stages=False,
    )
    finding_id = learn.new(FindingKind.LLM_NET_NEW).finding_id
    proof = ProofTest(target_finding_id=finding_id, test_file=PROOF_PATH, test_source=PROOF_SOURCE)
    answer = _answer(finding_id, LEDGER_FIXED, LEDGER_HEAD)
    ctx = _ctx(tmp_path / "run", {LEDGER: LEDGER_HEAD}, manifest=LEDGER_MANIFEST)
    return _run(ctx, _config(), [_claim(), proof, answer], FakePatchSandbox(result))


def test_success_criteria_1_and_2_a_proof_is_asked_for_before_any_patch_and_counts_when_it_holds(
    tmp_path: Path,
) -> None:
    run = _net_new_run(tmp_path, HOLDS)

    assert run.purposes == ["verdict", "proof", "patch"]
    proof_request, patch_request = run.llm.requests[1:]
    assert "token_hex" not in proof_request.input_text, "the proof call saw nothing of a patch"
    assert PROOF_LINE not in patch_request.input_text, "the patch call saw nothing of the proof"
    finding = run.new(FindingKind.LLM_NET_NEW)
    record = run.decided(finding)
    assert record.accepted_patch is not None
    assert record.accepted_patch.unified_diff == _diff(LEDGER_FIXED, LEDGER_HEAD, LEDGER)
    assert ("c4", True) in run.checks(finding)
    (request,) = run.sandbox.requests
    assert request.proof is not None and request.proof.test_source == PROOF_SOURCE
    assert run.outcome.proof_requests.asked == 1
    assert len(run.outcome.proof_requests.proofs) == 1
    counts = run.outcome.patch_counts
    assert (counts.accepted, counts.proofs_sent, counts.proofs_held) == (1, 1, 1)
    lines = run.summary.split("\n")
    start = lines.index(f"{PROOF_HEADING} (1)")
    assert lines[start + 1].startswith("- test written by the model")
    assert lines[start + 2] == f"  - for finding `{finding.finding_id}`"
    assert lines[start + 3] == f"  - test file `{PROOF_PATH}`"
    assert f"  - `{PROOF_LINE}`" in lines[start:]


def test_a_proof_that_did_not_fail_before_gives_no_patch_no_c4_and_no_proof_in_the_summary(
    tmp_path: Path,
) -> None:
    seen = PatchSandboxResult(
        patch_applied=True,
        default_branch_tests_passed=True,
        proof_failed_before=False,
        proof_passed_after=True,
    )
    run = _net_new_run(tmp_path, seen)

    assert run.purposes == ["verdict", "proof", "patch"]
    finding = run.new(FindingKind.LLM_NET_NEW)
    _no_patch(run, finding)
    assert "c4" not in [name for name, _ in run.checks(finding)]
    assert PROOF_HEADING not in run.summary
    assert PROOF_LINE not in run.summary
    (patch,) = run.outcome.patches
    assert patch.proof is not None and patch.proof_holds is False


def test_no_delimiter_and_no_line_of_a_patch_prompt_is_stored_or_published(
    tmp_path: Path,
) -> None:
    run = _net_new_run(tmp_path, HOLDS)

    assert len(run.time.drawn) == 3 and len(set(run.time.drawn)) == 3
    for request, delimiter in zip(run.llm.requests, run.time.drawn, strict=True):
        assert delimiter in request.input_text
    assert run.llm.requests[1].system_prompt is prompts.PROOF_SYSTEM_PROMPT
    assert run.llm.requests[2].system_prompt is prompts.PATCH_SYSTEM_PROMPT
    prompt_lines = [
        line
        for prompt in (prompts.PROOF_SYSTEM_PROMPT, prompts.PATCH_SYSTEM_PROMPT)
        for line in prompt.split("\n")
        if line.strip()
    ]
    assert len(prompt_lines) >= 6
    for text in run.stored():
        for delimiter in run.time.drawn:
            assert delimiter not in text
        for line in prompt_lines:
            assert line not in text


# ------------------------------------------------------------------ a route finding


def _route_run(tmp_path: Path, after: str) -> Run:
    """A new admin route without the rule's dependency; no scanner fires.
    The changed route file calls for analysis, so one verdict is asked for
    first; it says nothing. Code found the violation, so the patch is asked
    for without a verdict about it."""
    ctx = _ctx(tmp_path, {ADMIN_PATH: HEAD_ADMIN}, base=APP, manifest=ROUTES)
    (violation,) = [
        f for f in stages.manifest_checks(ctx) if f.kind is FindingKind.ROUTE_AUTH_VIOLATION
    ]
    answer = _answer(violation.finding_id, after, HEAD_ADMIN)
    return _run(ctx, _config(), [Verdict(), answer])


def test_a_route_without_its_dependency_stays_blocking_and_carries_the_accepted_patch(
    tmp_path: Path,
) -> None:
    fixed = HEAD_ADMIN.replace(UNGUARDED, GUARDED)
    run = _route_run(tmp_path, fixed)

    assert run.purposes == ["verdict", "patch"]
    assert run.outcome.record.verdict_envelopes[0].verdict.verdicts == []
    finding = run.new(FindingKind.ROUTE_AUTH_VIOLATION)
    assert finding.resolution is Resolution.BLOCKING
    record = run.decided(finding)
    assert record.rule_id == "gate.route-auth"
    assert record.accepted_patch is not None
    assert record.accepted_patch.unified_diff == _diff(fixed, HEAD_ADMIN, ADMIN_PATH)
    assert record.patch_release is PatchRelease.AGENT
    assert run.outcome.conclusion is Conclusion.FAILURE
    assert len(run.sandbox.requests) == 1


def test_a_patch_that_deletes_the_route_is_only_a_suggestion(tmp_path: Path) -> None:
    gone = HEAD_ADMIN.replace('@router.get("/secrets")\n', "")
    run = _route_run(tmp_path, gone)

    finding = run.new(FindingKind.ROUTE_AUTH_VIOLATION)
    assert finding.resolution is Resolution.BLOCKING
    _suggested(run, finding, _diff(gone, HEAD_ADMIN, ADMIN_PATH))
    (patch,) = run.outcome.patches
    assert [c.detail for c in patch.checks if not c.passed] == ["route-gone", "changes-a-guard"]
    lines = [line for line in run.summary.splitlines() if line.startswith("  - why: ")]
    assert len(lines) == 2 and "Read the removed lines first" in lines[0]
    assert run.outcome.conclusion is Conclusion.FAILURE


# ------------------------------------------------------------------ the counts


def test_the_outcome_counts_an_accepted_patch_and_a_suggestion(tmp_path: Path) -> None:
    accepted = _v3(tmp_path / "accepted").outcome
    assert accepted.patch_counts == PatchCounts(proposals=1, accepted=1, sandbox_runs=1)
    assert accepted.patch_requests.asked == 1 and len(accepted.patch_requests.proposals) == 1
    assert accepted.proof_requests == ProofRequests()

    suggested = _v3(tmp_path / "suggested", rule=OWN_RULE).outcome
    assert suggested.patch_counts == PatchCounts(
        proposals=1,
        suggestions=1,
        unconfirmed_details=(DroppedCount("no-check-available", 1),),
    )
    assert suggested.patch_counts.sandbox_runs == 0
