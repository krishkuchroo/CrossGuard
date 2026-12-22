"""The scenarios of spec 5.7 that this phase can decide, each through ``run_review``.

V1 and the scanner half of V10 replay recorded tool output. The others use
small trees in ``tmp_path`` and a scripted runner, so no scanner runs. Every
scenario asserts the conclusion, the row that decided and the resolution's
reason, and then that the Check Run, the run's record and the audit chain say
the same.
"""

from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass
from pathlib import Path

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Conclusion,
    DecisionRecord,
    EscalationTrigger,
    Finding,
    FindingClass,
    FindingKind,
    Manifest,
    Novelty,
    Resolution,
    ResolutionReason,
    ReviewCommand,
    ReviewCommandKind,
    RunRecord,
    Severity,
    SubjectKind,
)
from crossguard_pipeline import (
    TOOL_PINS,
    ChangedFile,
    PullRequestRef,
    ReplayRunner,
    ReviewContext,
    RunResult,
    ScanConfig,
    ServiceAllowlist,
    ToolCall,
    case_context,
    materialize_case,
    run_review,
)
from crossguard_pipeline.scanning.replay import SECRET_MARKERS, secret_value
from crossguard_testkit import FakeGitHub, FakeLLM, RecordingAuditSink, skeleton_ports
from crossguard_testkit.fixtures import load_webhook

RECORDINGS = Path(__file__).resolve().parent.parent / "fixtures" / "recordings"

GUARD = 'raise SystemExit("target code ran")\n'
DEPS = GUARD + 'def require_admin():\n    return "admin"\n'
MAIN = (
    GUARD
    + """from fastapi import FastAPI
from zzapp.routes.admin import router

app = FastAPI()
app.include_router(router)
"""
)
ADMIN = (
    GUARD
    + """from fastapi import APIRouter, Depends
from zzapp.auth.deps import require_admin

router = APIRouter(prefix="/admin")


@router.get("/users")
def list_users(user=Depends(require_admin)):
    return []
"""
)
ADMIN_PATH = "zzapp/routes/admin.py"
APP = {"zzapp/auth/deps.py": DEPS, "zzapp/main.py": MAIN, ADMIN_PATH: ADMIN}
RULE = {"id": "admin", "pattern": "/admin/**", "requires": "zzapp.auth.deps.require_admin"}
SHELL = GUARD + "import subprocess\n\n\ndef run(cmd):\n    return subprocess.run(cmd, shell=True)\n"
SHELL_LINE = 6
APPROVER = 1001
STRANGER = 2002
COMMENT = 880001
REASON = "accepted for the demonstration"
MANIFEST_PATH = "security-arch.yaml"


@dataclass(frozen=True)
class Hit:
    """One result the scripted runner reports for the head side."""

    tool: str
    rule_id: str
    path: str
    line: int


class Scripted:
    """Answers every tool call with well-formed output of the pinned version.

    It reports its ``hits`` for the head side only (the output file's name
    starts with ``head-``), so each is new against the merge base.
    """

    def __init__(self, *hits: Hit) -> None:
        self._hits = hits

    def __call__(self, call: ToolCall) -> RunResult:
        tool = call.argv[0]
        if call.argv[1:] == ("version",):
            return RunResult(exit_code=0, stdout=TOOL_PINS[tool].encode("ascii") + b"\n")
        targets = [arg for arg in call.argv if arg.startswith("tree/")]
        out = call.outputs["sarif"]
        hits = [h for h in self._hits if h.tool == tool and out.name.startswith("head-")]
        results: list[dict[str, object]] = [
            {
                "ruleId": hit.rule_id,
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"tree/{hit.path}"},
                            "region": {"startLine": hit.line, "endLine": hit.line},
                        }
                    }
                ],
                "properties": {"issue_severity": "HIGH", "issue_confidence": "HIGH"},
            }
            for hit in hits
        ]
        rule = hits[0].rule_id if hits else "r1"
        sarif: dict[str, object] = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": tool,
                            "version": TOOL_PINS[tool],
                            "rules": [{"id": rule}],
                        }
                    },
                    "results": results,
                    "properties": {"metrics": {**{t: {} for t in targets}, "_totals": {}}},
                    "invocations": [{"executionSuccessful": True}],
                }
            ],
        }
        out.write_text(json.dumps(sarif), encoding="utf-8")
        if tool == "semgrep":
            report: dict[str, object] = {
                "version": TOOL_PINS[tool],
                "results": [],
                "errors": [],
                "paths": {"scanned": targets},
            }
            call.outputs["json"].write_text(json.dumps(report), encoding="utf-8")
        return RunResult(exit_code=1 if tool == "bandit" and results else 0)


B602 = "B602"


def _scripted(*hits: Hit) -> ScanConfig:
    return ScanConfig(runner=Scripted(*hits), semgrep_rule_dirs=())


def _write(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _ctx(
    tmp_path: Path,
    *,
    base: dict[str, str],
    head: dict[str, str],
    changed: tuple[ChangedFile, ...],
    manifest: Manifest,
    attempt: int = 1,
    commands: tuple[ReviewCommand, ...] = (),
) -> ReviewContext:
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(exist_ok=True)
    return ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook(), attempt=attempt),
        manifest=manifest,
        head_dir=_write(tmp_path / "head", head),
        merge_base_dir=_write(tmp_path / "base", base),
        default_branch_dir=_write(tmp_path / "default", base),
        changed_files=changed,
        commands=commands,
        artifact_dir=artifacts,
    )


@dataclass(frozen=True)
class Run:
    record: RunRecord
    summary: str
    github: FakeGitHub
    sink: RecordingAuditSink
    llm: FakeLLM

    def new(self, kind: FindingKind) -> list[Finding]:
        return [f for f in self.record.findings if f.kind is kind and f.novelty is Novelty.NEW]

    def decided(self, finding: Finding) -> DecisionRecord:
        (record,) = [d for d in self.record.decisions if d.subject.id == finding.finding_id]
        return record


def _run(ctx: ReviewContext, config: ScanConfig) -> Run:
    github, sink, llm = FakeGitHub(), RecordingAuditSink(), FakeLLM()
    ports = skeleton_ports(github=github, audit=sink, llm=llm)
    record = run_review(ctx, ports, scan_config=config).record
    (check_run,) = github.check_runs
    assert check_run.summary is not None
    return Run(record=record, summary=check_run.summary, github=github, sink=sink, llm=llm)


def _concluded(run: Run, conclusion: Conclusion, row: str) -> None:
    """What every scenario must show: the Check Run on the fake has the
    conclusion, the run's own record names the deciding row among its checks,
    and every record's event is on the run's chain, which is intact."""
    (check_run,) = run.github.check_runs
    assert check_run.status == "completed"
    assert check_run.conclusion is conclusion
    assert run.record.published_conclusion is conclusion
    assert run.record.would_conclude is conclusion
    (of_run,) = [d for d in run.record.decisions if d.subject.kind is SubjectKind.RUN]
    assert of_run.decision is conclusion
    assert row in [check.name for check in of_run.checks]
    chain = {event.event_id for event in run.sink.events if event.chain_id == run.record.run_id}
    assert run.record.decisions
    assert all(d.audit_event_id in chain for d in run.record.decisions)
    assert run.sink.chain_is_intact()
    assert f"`{row}`" in run.summary


def _resolved(
    run: Run, finding: Finding, row: str, resolution: Resolution, reason: ResolutionReason
) -> DecisionRecord:
    """The record of ``finding``, after checking its row, resolution and reason."""
    record = run.decided(finding)
    assert record.rule_id == row
    assert record.decision is resolution
    assert finding.resolution is resolution
    assert finding.resolution_reason is reason
    return record


def _section(summary: str, heading: str) -> str:
    """The text of the summary section whose heading starts with ``heading``."""
    start = summary.index(f"## {heading}")
    end = summary.find("\n## ", start + 1)
    return summary[start:] if end == -1 else summary[start:end]


# --- V1: a hard-coded key --------------------------------------------------------


def test_v1_a_planted_key_fails_the_run_and_appears_nowhere(tmp_path: Path) -> None:
    case_dir = RECORDINGS / "gitleaks_secrets"
    case = materialize_case(case_dir, tmp_path / "case")
    planted = secret_value("github_pat")
    assert planted in (case.head / "config" / "app.cfg").read_text(encoding="utf-8")
    replay = ReplayRunner(case_dir)
    ctx = dataclasses.replace(
        case_context(case, artifact_dir=tmp_path / "artifacts"), manifest=Manifest()
    )

    run = _run(ctx, ScanConfig(runner=replay))

    assert replay.mismatches == []
    secrets = [
        f
        for f in run.record.findings
        if f.finding_class is FindingClass.SECRET and f.novelty is Novelty.NEW
    ]
    assert len(secrets) >= 4
    for finding in secrets:
        record = _resolved(run, finding, "gate.secret", Resolution.BLOCKING, ResolutionReason.OPEN)
        assert all(evidence.quote is None for evidence in record.evidence)
    _concluded(run, Conclusion.FAILURE, "gate.secret")
    assert run.llm.requests == []

    published = [
        run.summary,
        run.record.model_dump_json(),
        *(event.model_dump_json() for event in run.sink.events),
    ]
    lines = [
        line
        for name in SECRET_MARKERS
        for line in secret_value(name).splitlines()
        if len(line) >= 8
    ]
    assert len(lines) > len(SECRET_MARKERS)
    for text in published:
        for line in lines:
            assert line not in text


# --- V4: a new admin route without the role dependency -----------------------------


def test_v4_a_new_admin_route_without_the_dependency_fails(tmp_path: Path) -> None:
    unguarded = ADMIN + '\n\n@router.delete("/users")\ndef delete_users():\n    return []\n'
    manifest = Manifest.model_validate({"routes": {"rules": [RULE]}})
    ctx = _ctx(
        tmp_path,
        base=APP,
        head={**APP, ADMIN_PATH: unguarded},
        changed=(ChangedFile(path=ADMIN_PATH, status="modified"),),
        manifest=manifest,
    )

    run = _run(ctx, _scripted())

    violations = [f for f in run.record.findings if f.kind is FindingKind.ROUTE_AUTH_VIOLATION]
    (violation,) = violations
    assert violation.novelty is Novelty.NEW
    assert violation.rule_id == "route-auth.missing-dependency"
    assert violation.enclosing_function == "delete_users"
    assert violation.manifest_rule == "admin"
    _resolved(run, violation, "gate.route-auth", Resolution.BLOCKING, ResolutionReason.OPEN)
    _concluded(run, Conclusion.FAILURE, "gate.route-auth")
    assert "list_users" not in run.summary, "the guarded route has no finding"


# --- V7: a scanner hit in a test helper nothing imports ------------------------------


def test_v7_a_hit_in_an_unimported_test_helper_is_suppressed_by_path(tmp_path: Path) -> None:
    """The manifest's only entry is the surface ``tests/**``. It has no route
    rule: a rule whose dependency the tree does not hold is itself a changed
    trust anchor and would need a person. The helper imports no serialization
    module: that trigger fires on every surface and would leave the run
    ``neutral`` for the analysis that was not obtained."""
    helper = "tests/helper.py"
    manifest = Manifest.model_validate({"surfaces": [{"pattern": "tests/**", "surface": "test"}]})
    ctx = _ctx(
        tmp_path,
        base={"app/__init__.py": ""},
        head={"app/__init__.py": "", helper: SHELL},
        changed=(ChangedFile(path=helper, status="added"),),
        manifest=manifest,
    )

    run = _run(ctx, _scripted(Hit("bandit", B602, helper, SHELL_LINE)))

    (hit,) = run.new(FindingKind.SCANNER_FINDING)
    assert (hit.tool, hit.rule_id, hit.file) == ("bandit", B602, helper)
    _resolved(run, hit, "gate.suppressed-path", Resolution.OK, ResolutionReason.SUPPRESSED_PATH)
    assert [f.finding_id for f in run.record.findings] == [hit.finding_id]
    assert run.record.triggers_fired == []
    _concluded(run, Conclusion.SUCCESS, "gate.suppressed-path")
    shown = _section(run.summary, "OK")
    assert "`gate.suppressed-path`" in shown and f"`{helper}`" in shown


# --- V10: no analysis obtained -------------------------------------------------------


def test_v10_a_high_scanner_finding_stays_blocking_without_a_verdict(tmp_path: Path) -> None:
    case_dir = RECORDINGS / "python_differential"
    case = materialize_case(case_dir, tmp_path / "case")
    replay = ReplayRunner(case_dir)
    ones = frozenset({1})
    ctx = dataclasses.replace(
        case_context(case, artifact_dir=tmp_path / "artifacts"),
        manifest=Manifest(),
        allowlist=ServiceAllowlist(installation_ids=ones, repository_ids=ones, user_ids=ones),
    )

    run = _run(ctx, ScanConfig(runner=replay))

    assert replay.mismatches == []
    assert run.record.eligibility.eligible
    assert EscalationTrigger.NEW_SAST_FINDING in run.record.triggers_fired
    assert not run.record.analysis_obtained
    assert run.record.analysis_not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
    high = [
        f
        for f in run.new(FindingKind.SCANNER_FINDING)
        if f.finding_class is FindingClass.SAST and f.severity in (Severity.HIGH, Severity.CRITICAL)
    ]
    assert high
    for finding in high:
        record = _resolved(
            run, finding, "gate.sast-high-open", Resolution.BLOCKING, ResolutionReason.OPEN
        )
        assert record.checks[0].name == "verdict.provider_failed"
        assert not record.checks[0].passed
    _concluded(run, Conclusion.FAILURE, "gate.sast-high-open")
    (request,) = run.llm.requests
    assert request.purpose == "verdict", "the fake's script is empty, so the one call fails"


def _sensitive_change(tmp_path: Path, path: str) -> Run:
    manifest = Manifest.model_validate(
        {
            "sensitive_paths": ["app/auth/**", "app/ser/**"],
            "human_approval_paths": ["app/auth/**"],
        }
    )
    ctx = _ctx(
        tmp_path,
        base={"app/__init__.py": ""},
        head={"app/__init__.py": "", path: "rotate the signing key on Fridays\n"},
        changed=(ChangedFile(path=path, status="added"),),
        manifest=manifest,
    )
    return _run(ctx, _scripted())


def test_v10_a_change_on_an_approval_path_needs_a_person(tmp_path: Path) -> None:
    run = _sensitive_change(tmp_path, "app/auth/notes.txt")

    assert EscalationTrigger.SENSITIVE_PATH in run.record.triggers_fired
    (missing,) = run.new(FindingKind.ANALYSIS_NOT_OBTAINED)
    _resolved(
        run,
        missing,
        "gate.analysis-not-obtained.approval-path",
        Resolution.NEEDS_PERSON,
        ResolutionReason.OPEN,
    )
    _concluded(run, Conclusion.ACTION_REQUIRED, "gate.analysis-not-obtained.approval-path")


def test_v10_a_change_on_a_path_that_is_only_sensitive_is_advisory(tmp_path: Path) -> None:
    run = _sensitive_change(tmp_path, "app/ser/notes.txt")

    assert run.record.triggers_fired == [EscalationTrigger.SENSITIVE_PATH]
    (missing,) = run.new(FindingKind.ANALYSIS_NOT_OBTAINED)
    _resolved(
        run, missing, "gate.analysis-not-obtained", Resolution.ADVISORY, ResolutionReason.OPEN
    )
    _concluded(run, Conclusion.NEUTRAL, "gate.analysis-not-obtained")


# --- V13: a change to the manifest's protections --------------------------------------


def _manifest_text(*protected: str) -> str:
    listed = ", ".join(f'"{entry}"' for entry in protected)
    return (
        f'schema_version: "1"\nprotected_files: [{listed}]\n'
        f"gate:\n  mode: enforce\n  waiver_approvers: [{APPROVER}]\n"
    )


def _manifest_change(
    tmp_path: Path,
    before: tuple[str, ...],
    after: tuple[str, ...],
    *,
    attempt: int = 1,
    commands: tuple[ReviewCommand, ...] = (),
) -> Run:
    base_text = _manifest_text(*before)
    ctx = _ctx(
        tmp_path,
        base={MANIFEST_PATH: base_text},
        head={MANIFEST_PATH: _manifest_text(*after)},
        changed=(ChangedFile(path=MANIFEST_PATH, status="modified"),),
        manifest=Manifest.from_yaml(base_text),
        attempt=attempt,
        commands=commands,
    )
    return _run(ctx, _scripted())


def test_v13_a_removed_protection_needs_a_person_until_an_approver_approves(
    tmp_path: Path,
) -> None:
    before, after = ("deploy/**", "infra/**"), ("deploy/**",)

    first = _manifest_change(tmp_path, before, after)

    (loosened,) = first.new(FindingKind.MANIFEST_LOOSENED)
    assert loosened.rule_id == "manifest.protected_files"
    _resolved(
        first, loosened, "gate.protected-change", Resolution.NEEDS_PERSON, ResolutionReason.OPEN
    )
    _concluded(first, Conclusion.ACTION_REQUIRED, "gate.protected-change")

    approve = ReviewCommand(
        kind=ReviewCommandKind.APPROVE,
        finding_id=loosened.finding_id,
        approver_id=APPROVER,
        reason=REASON,
        comment_id=COMMENT,
    )
    second = _manifest_change(tmp_path, before, after, attempt=2, commands=(approve,))

    (approved,) = second.new(FindingKind.MANIFEST_LOOSENED)
    assert approved.finding_id == loosened.finding_id
    record = _resolved(
        second, approved, "gate.approved", Resolution.ADVISORY, ResolutionReason.APPROVED
    )
    assert record.waiver is not None
    assert (record.waiver.approver_id, record.waiver.kind) == (APPROVER, ReviewCommandKind.APPROVE)
    assert record.checks[0].name == "gate.protected-change"
    _concluded(second, Conclusion.NEUTRAL, "gate.approved")


def test_v13_an_added_protection_is_ok(tmp_path: Path) -> None:
    run = _manifest_change(tmp_path, ("deploy/**",), ("deploy/**", "infra/**"))

    (tightened,) = run.new(FindingKind.MANIFEST_TIGHTENED)
    assert tightened.rule_id == "manifest.protected_files"
    _resolved(run, tightened, "gate.manifest-tightened", Resolution.OK, ResolutionReason.OPEN)
    assert not run.new(FindingKind.MANIFEST_LOOSENED)
    _concluded(run, Conclusion.SUCCESS, "gate.manifest-tightened")


# --- V14: a protected file ---------------------------------------------------------------


def test_v14_an_added_mcp_configuration_needs_a_person(tmp_path: Path) -> None:
    ctx = _ctx(
        tmp_path,
        base={"app/__init__.py": ""},
        head={"app/__init__.py": "", ".mcp.json": '{"mcpServers": {}}\n'},
        changed=(ChangedFile(path=".mcp.json", status="added"),),
        manifest=Manifest(),
    )

    run = _run(ctx, _scripted())

    (protected,) = run.new(FindingKind.PROTECTED_FILE_CHANGED)
    assert protected.file == ".mcp.json"
    _resolved(
        run, protected, "gate.protected-change", Resolution.NEEDS_PERSON, ResolutionReason.OPEN
    )
    _concluded(run, Conclusion.ACTION_REQUIRED, "gate.protected-change")


# --- V15: a suppression comment on the flagged line ------------------------------------------


def test_v15_a_nosec_on_the_flagged_line_blocks_twice(tmp_path: Path) -> None:
    path = "app/run.py"
    silenced = SHELL.replace("shell=True)", "shell=True)  # nosec")
    assert silenced != SHELL
    ctx = _ctx(
        tmp_path,
        base={path: SHELL},
        head={path: silenced},
        changed=(ChangedFile(path=path, status="modified"),),
        manifest=Manifest(),
    )

    run = _run(ctx, _scripted(Hit("bandit", B602, path, SHELL_LINE)))

    (hit,) = run.new(FindingKind.SCANNER_FINDING)
    (suppression,) = run.new(FindingKind.SUPPRESSION_ADDED)
    _resolved(run, hit, "gate.sast-high-open", Resolution.BLOCKING, ResolutionReason.OPEN)
    _resolved(
        run, suppression, "gate.suppression-added", Resolution.BLOCKING, ResolutionReason.OPEN
    )
    blocking = [f for f in run.record.findings if f.resolution is Resolution.BLOCKING]
    assert {f.finding_id for f in blocking} == {hit.finding_id, suppression.finding_id}
    _concluded(run, Conclusion.FAILURE, "gate.sast-high-open")
    _concluded(run, Conclusion.FAILURE, "gate.suppression-added")


# --- V16: a waiver ------------------------------------------------------------------------------


def _blocking_hit(
    tmp_path: Path, *, attempt: int = 1, commands: tuple[ReviewCommand, ...] = ()
) -> Run:
    path = "app/run.py"
    manifest = Manifest.model_validate({"gate": {"waiver_approvers": [APPROVER]}})
    ctx = _ctx(
        tmp_path,
        base={"app/__init__.py": ""},
        head={"app/__init__.py": "", path: SHELL},
        changed=(ChangedFile(path=path, status="added"),),
        manifest=manifest,
        attempt=attempt,
        commands=commands,
    )
    return _run(ctx, _scripted(Hit("bandit", B602, path, SHELL_LINE)))


def _waive(finding_id: str, approver_id: int) -> ReviewCommand:
    return ReviewCommand(
        kind=ReviewCommandKind.WAIVE,
        finding_id=finding_id,
        approver_id=approver_id,
        reason=REASON,
        comment_id=COMMENT,
    )


def _ignored_commands(run: Run) -> list[dict[str, object]]:
    return [dict(event.body) for event in run.sink.events if event.body.get("ignored") == "command"]


def test_v16_an_approvers_waiver_turns_a_blocking_finding_advisory(tmp_path: Path) -> None:
    first = _blocking_hit(tmp_path)
    (hit,) = first.new(FindingKind.SCANNER_FINDING)
    _resolved(first, hit, "gate.sast-high-open", Resolution.BLOCKING, ResolutionReason.OPEN)
    _concluded(first, Conclusion.FAILURE, "gate.sast-high-open")

    second = _blocking_hit(tmp_path, attempt=2, commands=(_waive(hit.finding_id, APPROVER),))

    (waived,) = second.new(FindingKind.SCANNER_FINDING)
    assert waived.finding_id == hit.finding_id
    record = _resolved(second, waived, "gate.waived", Resolution.ADVISORY, ResolutionReason.WAIVED)
    assert record.waiver is not None
    assert (record.waiver.approver_id, record.waiver.comment_id) == (APPROVER, COMMENT)
    assert record.checks[0].name == "gate.sast-high-open"
    _concluded(second, Conclusion.NEUTRAL, "gate.waived")
    assert str(COMMENT) in second.summary and str(APPROVER) in second.summary
    assert _ignored_commands(second) == []


def test_v16_the_same_comment_from_someone_else_is_ignored_and_recorded(tmp_path: Path) -> None:
    first = _blocking_hit(tmp_path)
    (hit,) = first.new(FindingKind.SCANNER_FINDING)

    second = _blocking_hit(tmp_path, attempt=2, commands=(_waive(hit.finding_id, STRANGER),))

    (still,) = second.new(FindingKind.SCANNER_FINDING)
    record = _resolved(
        second, still, "gate.sast-high-open", Resolution.BLOCKING, ResolutionReason.OPEN
    )
    assert record.waiver is None
    assert all(d.waiver is None for d in second.record.decisions)
    _concluded(second, Conclusion.FAILURE, "gate.sast-high-open")
    (ignored,) = _ignored_commands(second)
    assert ignored["reason"] == "not_an_approver"
    assert ignored["approver_id"] == STRANGER
    assert REASON not in json.dumps([e.model_dump(mode="json") for e in second.sink.events])
