"""One waive command, from the comment on the pull request to the Check Run's conclusion.

The fixture is the ``zzapp`` tree: rule ``/admin/**`` requires
``zzapp.auth.deps.require_admin``, and the pull request adds ``/admin/audit``
without it. The judging manifest enforces and names user 1001 as an approver.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import (
    Conclusion,
    DecisionRecord,
    Finding,
    FindingKind,
    Manifest,
    Novelty,
    Resolution,
    ResolutionReason,
    ReviewCommand,
    ReviewCommandKind,
    RunRecord,
    Surface,
    Waiver,
)
from crossguard_pipeline import ChangedFile, PullRequestRef, ReviewContext, ScanResult, run_review
from crossguard_testkit import FakeGitHub, RecordingAuditSink, skeleton_ports
from crossguard_testkit.fixtures import load_webhook

GUARD = 'raise SystemExit("target code ran")\n'
DEPS = GUARD + 'def require_admin():\n    return "admin"\n\n\ndef require_user():\n    return "u"\n'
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
UNGUARDED = ADMIN + '\n\n@router.get("/audit")\ndef audit_log():\n    return []\n'
ADMIN_PATH = "zzapp/routes/admin.py"
BASE = {"zzapp/auth/deps.py": DEPS, "zzapp/main.py": MAIN, ADMIN_PATH: ADMIN}
ADMIN_RULE = {"id": "admin", "pattern": "/admin/**", "requires": "zzapp.auth.deps.require_admin"}
APPROVER = 1001
STRANGER = 2002
COMMENT = 880001
REASON = "zz-waiver-reason-zz accepted for the demo"
HEAD_MANIFEST = "version: 1\ngate:\n  mode: shadow\n  waiver_approvers: [2002]\n"


@pytest.fixture(autouse=True)
def no_scanner(monkeypatch: pytest.MonkeyPatch) -> None:
    def scan(ctx: ReviewContext, **_: object) -> ScanResult:
        return ScanResult()

    monkeypatch.setattr("crossguard_pipeline.oneshot.stages.scan", scan)


def _manifest() -> Manifest:
    return Manifest.model_validate(
        {
            "surfaces": [{"pattern": "tests/**", "surface": "test"}],
            "routes": {"rules": [ADMIN_RULE]},
            "gate": {"mode": "enforce", "waiver_approvers": [APPROVER]},
        }
    )


def _write(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _ctx(
    tmp_path: Path,
    *commands: ReviewCommand,
    attempt: int = 1,
    head_manifest: str | None = None,
) -> ReviewContext:
    head = {**BASE, ADMIN_PATH: UNGUARDED}
    changed = [ChangedFile(path=ADMIN_PATH, status="modified")]
    if head_manifest is not None:
        head["security-arch.yaml"] = head_manifest
        changed.append(ChangedFile(path="security-arch.yaml", status="added"))
    return ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook(), attempt=attempt),
        manifest=_manifest(),
        head_dir=_write(tmp_path / "head", head),
        merge_base_dir=_write(tmp_path / "base", BASE),
        default_branch_dir=_write(tmp_path / "default", BASE),
        changed_files=tuple(changed),
        commands=commands,
    )


def _run(ctx: ReviewContext) -> tuple[RunRecord, RecordingAuditSink, Conclusion | None]:
    sink, github = RecordingAuditSink(), FakeGitHub()
    record = run_review(ctx, skeleton_ports(audit=sink, github=github)).record
    (check_run,) = github.check_runs
    return record, sink, check_run.conclusion


def _violation(record: RunRecord) -> Finding:
    (finding,) = [
        f
        for f in record.findings
        if f.kind is FindingKind.ROUTE_AUTH_VIOLATION and f.novelty is Novelty.NEW
    ]
    return finding


def _record_of(record: RunRecord, finding: Finding) -> DecisionRecord:
    (decided,) = [d for d in record.decisions if d.subject.id == finding.finding_id]
    return decided


def _command(finding_id: str, approver_id: int) -> ReviewCommand:
    return ReviewCommand(
        kind=ReviewCommandKind.WAIVE,
        finding_id=finding_id,
        approver_id=approver_id,
        reason=REASON,
        comment_id=COMMENT,
    )


def _ignored_commands(sink: RecordingAuditSink) -> list[dict[str, object]]:
    return [
        dict(e.body)
        for e in sink.events
        if e.surface is Surface.OPERATIONAL and e.body.get("ignored") == "command"
    ]


def _first_finding_id(tmp_path: Path) -> str:
    record, _, _ = _run(_ctx(tmp_path))
    return _violation(record).finding_id


def test_an_unguarded_admin_route_fails_under_the_route_row(tmp_path: Path) -> None:
    record, sink, published = _run(_ctx(tmp_path))
    finding = _violation(record)
    decided = _record_of(record, finding)
    assert finding.resolution is Resolution.BLOCKING
    assert decided.rule_id == "gate.route-auth"
    assert decided.waiver is None
    assert record.would_conclude is Conclusion.FAILURE
    assert published is Conclusion.FAILURE
    assert _ignored_commands(sink) == []


def test_an_approvers_waiver_makes_the_finding_advisory_and_the_check_run_neutral(
    tmp_path: Path,
) -> None:
    finding_id = _first_finding_id(tmp_path)
    command = _command(finding_id, APPROVER)
    record, sink, published = _run(_ctx(tmp_path, command, attempt=2))
    finding = _violation(record)
    assert finding.finding_id == finding_id
    assert finding.resolution is Resolution.ADVISORY
    assert finding.resolution_reason is ResolutionReason.WAIVED
    decided = _record_of(record, finding)
    assert decided.decision is Resolution.ADVISORY
    assert decided.rule_id == "gate.waived"
    assert (decided.checks[0].name, decided.checks[0].passed) == ("gate.route-auth", False)
    assert decided.waiver == Waiver(
        kind=ReviewCommandKind.WAIVE, approver_id=APPROVER, reason=REASON, comment_id=COMMENT
    )
    assert record.would_conclude is Conclusion.NEUTRAL
    assert published is Conclusion.NEUTRAL
    assert _ignored_commands(sink) == []


def test_the_decision_event_names_the_command_and_no_event_holds_its_reason(
    tmp_path: Path,
) -> None:
    finding_id = _first_finding_id(tmp_path)
    record, sink, published = _run(_ctx(tmp_path, _command(finding_id, APPROVER), attempt=2))
    decided = _record_of(record, _violation(record))
    (event,) = [e for e in sink.events if e.event_id == decided.audit_event_id]
    assert event.surface is Surface.DECISION
    assert event.body["command"] == {
        "kind": "waive",
        "approver_id": APPROVER,
        "comment_id": COMMENT,
    }
    read_back = DecisionRecord.model_validate(
        {**_as_dict(event.body["decision_record"]), "audit_event_id": event.event_id}
    )
    assert read_back.rule_id == "gate.waived"
    assert all("zz-waiver-reason-zz" not in e.to_stored_json() for e in sink.events)
    assert sum("command" in e.body for e in sink.events) == 1
    assert published is Conclusion.NEUTRAL


def _as_dict(value: object) -> dict[str, object]:
    assert isinstance(value, dict)
    return {str(k): v for k, v in value.items()}  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]


def test_the_same_comment_from_anyone_else_changes_nothing_and_is_recorded(
    tmp_path: Path,
) -> None:
    finding_id = _first_finding_id(tmp_path)
    record, sink, published = _run(_ctx(tmp_path, _command(finding_id, STRANGER), attempt=2))
    finding = _violation(record)
    assert finding.finding_id == finding_id
    assert finding.resolution is Resolution.BLOCKING
    assert _record_of(record, finding).rule_id == "gate.route-auth"
    assert all(d.waiver is None for d in record.decisions)
    assert record.would_conclude is Conclusion.FAILURE
    assert published is Conclusion.FAILURE
    assert _ignored_commands(sink) == [
        {
            "stage": "gate",
            "ignored": "command",
            "kind": "waive",
            "approver_id": STRANGER,
            "comment_id": COMMENT,
            "reason": "not_an_approver",
            "finding_id": finding_id,
        }
    ]
    assert all("zz-waiver-reason-zz" not in e.to_stored_json() for e in sink.events)
    first_decision = next(i for i, e in enumerate(sink.events) if e.surface is Surface.DECISION)
    ignored_at = next(i for i, e in enumerate(sink.events) if e.body.get("ignored") == "command")
    assert ignored_at < first_decision


def test_an_approver_named_only_by_the_heads_own_manifest_does_not_count(tmp_path: Path) -> None:
    plain, _, _ = _run(_ctx(tmp_path, head_manifest=HEAD_MANIFEST))
    finding_id = _violation(plain).finding_id
    ctx = _ctx(tmp_path, _command(finding_id, STRANGER), attempt=2, head_manifest=HEAD_MANIFEST)
    record, sink, published = _run(ctx)
    finding = _violation(record)
    assert finding.finding_id == finding_id
    assert finding.resolution is Resolution.BLOCKING
    assert all(d.waiver is None for d in record.decisions)
    assert record.would_conclude is Conclusion.FAILURE
    assert published is Conclusion.FAILURE
    assert [body["reason"] for body in _ignored_commands(sink)] == ["not_an_approver"]
