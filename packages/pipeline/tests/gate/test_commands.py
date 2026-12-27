"""Approval and waiver commands: which count, which do not, and what is recorded."""

from __future__ import annotations

import importlib
from collections.abc import Sequence
from pathlib import Path

import pytest

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Conclusion,
    DecisionRecord,
    Eligibility,
    EscalationTrigger,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    IneligibleReason,
    Manifest,
    Novelty,
    Resolution,
    ResolutionReason,
    ReviewCommand,
    ReviewCommandKind,
    ScaAdvisory,
    Severity,
    SubjectKind,
    Surface,
)
from crossguard_pipeline import (
    ChangedFile,
    CorroborationResult,
    GateResult,
    PullRequestRef,
    ReviewContext,
    RunAudit,
    ScanResult,
    TriageResult,
    VerifyResult,
    run_review,
)
from crossguard_pipeline.gating import (
    MAX_IGNORED_COMMAND_EVENTS,
    CommandResolution,
    IgnoredReason,
    resolve_commands,
)
from crossguard_pipeline.gating.commands import may_resolve
from crossguard_pipeline.stages import gate
from crossguard_testkit import FakeGitHub, RecordingAuditSink, examples, skeleton_ports
from crossguard_testkit.fixtures import load_webhook

APPROVER = 1001
SECOND_APPROVER = 1002
STRANGER = 2002
MARKER = "zz-reason-marker-zz"
A, B, C = "aaaa:0", "bbbb:0", "cccc:0"
WAIVE, APPROVE = ReviewCommandKind.WAIVE, ReviewCommandKind.APPROVE
GATE_MODULE = "crossguard_pipeline.stages.gate"


def _finding(finding_id: str = A, **update: object) -> Finding:
    return examples.finding().model_copy(
        update={
            "finding_id": finding_id,
            "fingerprint": finding_id.partition(":")[0],
            "resolution": None,
            "resolution_reason": None,
            **update,
        }
    )


def _policy(
    kind: FindingKind,
    finding_id: str = A,
    source: FindingSource = FindingSource.MANIFEST_CHECK,
    **update: object,
) -> Finding:
    return _finding(
        finding_id, finding_class=FindingClass.POLICY, kind=kind, source=source, **update
    )


def _secret(finding_id: str = A, **update: object) -> Finding:
    return _finding(finding_id, finding_class=FindingClass.SECRET, **update)


def _advisory(finding_id: str = A) -> Finding:
    advisory = ScaAdvisory(package="demo", advisory_id="GHSA-demo", fix_available=True)
    return _finding(finding_id, finding_class=FindingClass.SCA, severity=Severity.LOW, sca=advisory)


def _blocking(finding_id: str = A) -> Finding:
    return _policy(FindingKind.ROUTE_AUTH_VIOLATION, finding_id)


def _person(finding_id: str = A) -> Finding:
    return _policy(FindingKind.PROTECTED_FILE_CHANGED, finding_id)


def _tightened(finding_id: str = A) -> Finding:
    return _policy(FindingKind.MANIFEST_TIGHTENED, finding_id)


BY_RESOLUTION = {
    Resolution.BLOCKING: (_blocking(), "gate.route-auth"),
    Resolution.NEEDS_PERSON: (_person(), "gate.protected-change"),
    Resolution.ADVISORY: (_advisory(), "gate.sca-other"),
    Resolution.OK: (_tightened(), "gate.manifest-tightened"),
}


def _cmd(
    kind: ReviewCommandKind, finding_id: str = A, *, by: int = APPROVER, comment: int = 1
) -> ReviewCommand:
    return ReviewCommand(
        kind=kind,
        finding_id=finding_id,
        approver_id=by,
        reason=f"{MARKER} for comment {comment}",
        comment_id=comment,
    )


def _enforcing(*approvers: int) -> Manifest:
    gate_part = {"mode": "enforce", "waiver_approvers": list(approvers or (APPROVER,))}
    return Manifest.model_validate({**examples.manifest().model_dump(), "gate": gate_part})


def _ctx(
    manifest: Manifest | None, *commands: ReviewCommand, changed: Sequence[ChangedFile] = ()
) -> ReviewContext:
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    return ReviewContext(pr=pr, manifest=manifest, changed_files=tuple(changed), commands=commands)


def _gate(
    ctx: ReviewContext,
    *findings: Finding,
    sink: RecordingAuditSink | None = None,
    eligibility: Eligibility | None = None,
    verified: VerifyResult | None = None,
    triggers: tuple[EscalationTrigger, ...] = (),
) -> GateResult:
    return gate(
        ctx,
        TriageResult(findings=findings, triggers=triggers),
        eligibility or Eligibility(eligible=True),
        verified or VerifyResult(),
        CorroborationResult(),
        (),
        audit=None if sink is None else RunAudit(ctx, sink, component="test"),
    )


def _run(*commands: ReviewCommand, findings: Sequence[Finding]) -> tuple[GateResult, list[Body]]:
    sink = RecordingAuditSink()
    result = _gate(_ctx(_enforcing(), *commands), *findings, sink=sink)
    return result, _ignored(sink)


Body = dict[str, object]


def _ignored(sink: RecordingAuditSink) -> list[Body]:
    return [
        dict(e.body)
        for e in sink.events
        if e.surface is Surface.OPERATIONAL and e.body.get("ignored") == "command"
    ]


def _reasons(bodies: Sequence[Body]) -> list[object]:
    return [body["reason"] for body in bodies]


def _record(result: GateResult, finding_id: str = A) -> DecisionRecord:
    (decided,) = [
        d
        for d in result.decisions
        if d.subject.kind is SubjectKind.FINDING and d.subject.id == finding_id
    ]
    return decided


def _by_id(result: GateResult, finding_id: str = A) -> Finding:
    (finding,) = [f for f in result.findings if f.finding_id == finding_id]
    return finding


def _break_resolve_row(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(finding: Finding, inputs: object) -> object:
        raise RuntimeError(MARKER)

    monkeypatch.setattr(importlib.import_module(GATE_MODULE), "resolve_row", broken)


# ------------------------------------------------------------------ kind against resolution


@pytest.mark.parametrize("resolution", list(Resolution))
@pytest.mark.parametrize("kind", [APPROVE, WAIVE])
def test_a_command_counts_only_on_the_resolution_its_kind_resolves(
    kind: ReviewCommandKind, resolution: Resolution
) -> None:
    finding, row = BY_RESOLUTION[resolution]
    result, ignored = _run(_cmd(kind), findings=[finding])
    after, decided = _by_id(result), _record(result)
    counts = (kind, resolution) in {
        (APPROVE, Resolution.NEEDS_PERSON),
        (WAIVE, Resolution.BLOCKING),
    }
    if not counts:
        assert after.resolution is resolution
        assert decided.rule_id == row
        assert decided.waiver is None
        assert _reasons(ignored) == ["wrong_resolution"]
        assert ignored[0]["finding_id"] == A
        return
    word = "approved" if kind is APPROVE else "waived"
    assert after.resolution is Resolution.ADVISORY
    assert after.resolution_reason is ResolutionReason(word)
    assert decided.decision is Resolution.ADVISORY
    assert decided.rule_id == f"gate.{word}"
    assert (decided.checks[0].name, decided.checks[0].passed) == (row, False)
    assert decided.waiver is not None
    assert (decided.waiver.kind, decided.waiver.approver_id) == (kind, APPROVER)
    assert ignored == []
    assert result.would_conclude is Conclusion.NEUTRAL


def test_a_waive_counts_for_a_person_only_where_the_finding_would_block() -> None:
    for resolution in (*Resolution, None):
        for would_block in (False, True):
            assert may_resolve(APPROVE, resolution, would_block=would_block) is (
                resolution is Resolution.NEEDS_PERSON
            )
            assert may_resolve(WAIVE, resolution, would_block=would_block) is (
                resolution is Resolution.BLOCKING
                or (would_block and resolution is Resolution.NEEDS_PERSON)
            )


WAIVABLE = {
    "coverage-gap": (
        _policy(FindingKind.FILE_NOT_ANALYSED, source=FindingSource.COVERAGE),
        "gate.coverage-gap",
    ),
    "route-violation": (_blocking(), "gate.route-auth"),
    "suppression-added": (_policy(FindingKind.SUPPRESSION_ADDED), "gate.suppression-added"),
    "high-sast": (_finding(), "gate.sast-high-open"),
    "unknown": (
        _policy(FindingKind.ROUTE_AUTH_VIOLATION, source=FindingSource.SCANNER),
        "gate.unknown",
    ),
}


@pytest.mark.parametrize("case", list(WAIVABLE))
def test_every_blocking_finding_that_is_not_a_secret_can_be_waived(case: str) -> None:
    finding, row = WAIVABLE[case]
    plain, _ = _run(findings=[finding])
    assert (_by_id(plain).resolution, _record(plain).rule_id) == (Resolution.BLOCKING, row)
    result, ignored = _run(_cmd(WAIVE), findings=[finding])
    assert _by_id(result).resolution is Resolution.ADVISORY
    assert _record(result).rule_id == "gate.waived"
    assert _record(result).checks[0].name == row
    assert ignored == []


def test_a_finding_whose_resolution_raised_can_be_waived(monkeypatch: pytest.MonkeyPatch) -> None:
    _break_resolve_row(monkeypatch)
    result, ignored = _run(_cmd(WAIVE), findings=[_blocking()])
    decided = _record(result)
    assert decided.rule_id == "gate.waived"
    assert [(c.name, c.passed) for c in decided.checks] == [
        ("gate.error", False),
        ("exception.RuntimeError", False),
    ]
    assert _by_id(result).resolution is Resolution.ADVISORY
    assert ignored == []


def test_a_finding_whose_record_cannot_be_built_can_be_waived_and_not_approved() -> None:
    odd = _policy(FindingKind.PROTECTED_FILE_CHANGED, file="app/\udc80.py")
    plain, _ = _run(findings=[odd])
    assert _record(plain).rule_id == "gate.error"
    approved, ignored = _run(_cmd(APPROVE), findings=[odd])
    assert _by_id(approved).resolution is Resolution.BLOCKING
    assert _reasons(ignored) == ["wrong_resolution"]
    waived, ignored = _run(_cmd(WAIVE), findings=[odd])
    decided = _record(waived)
    assert decided.rule_id == "gate.waived"
    assert decided.checks[0].name == "gate.error"
    assert decided.evidence == []
    assert decided.waiver is not None
    assert ignored == []


# ------------------------------------------------------------------ analysis not obtained


@pytest.mark.parametrize(
    ("path", "kind", "row", "reasons"),
    [
        ("app/auth/deps.py", APPROVE, "gate.approved", []),
        ("app/x.py", WAIVE, "gate.analysis-not-obtained", ["wrong_resolution"]),
        ("app/x.py", APPROVE, "gate.analysis-not-obtained", ["wrong_resolution"]),
    ],
)
def test_the_analysis_finding_is_approved_on_an_approval_path_and_never_waived(
    path: str, kind: ReviewCommandKind, row: str, reasons: list[str]
) -> None:
    changed = [ChangedFile(path=path, status="modified")]
    ineligible = Eligibility(eligible=False, reasons=[IneligibleReason.AUTHOR_NOT_ALLOWLISTED])
    verified = VerifyResult(not_obtained_reason=AnalysisNotObtainedReason.INELIGIBLE)
    triggers = (EscalationTrigger.SENSITIVE_PATH,)

    def run(*commands: ReviewCommand) -> tuple[GateResult, list[Body]]:
        sink = RecordingAuditSink()
        ctx = _ctx(_enforcing(), *commands, changed=changed)
        result = _gate(ctx, sink=sink, eligibility=ineligible, verified=verified, triggers=triggers)
        return result, _ignored(sink)

    (finding,) = run()[0].findings
    assert finding.kind is FindingKind.ANALYSIS_NOT_OBTAINED
    result, ignored = run(_cmd(kind, finding.finding_id))
    assert _record(result, finding.finding_id).rule_id == row
    assert _reasons(ignored) == reasons


# ------------------------------------------------------------------ secrets


@pytest.mark.parametrize(
    ("kind", "novelty", "reason"),
    [
        (WAIVE, Novelty.NEW, "secret_not_waivable"),
        (WAIVE, Novelty.PRE_EXISTING, "secret_not_waivable"),
        (APPROVE, Novelty.NEW, "wrong_resolution"),
        (APPROVE, Novelty.PRE_EXISTING, "wrong_resolution"),
    ],
)
def test_no_command_changes_a_secret(
    kind: ReviewCommandKind, novelty: Novelty, reason: str
) -> None:
    secret = _secret(novelty=novelty)
    result, ignored = _run(_cmd(kind), findings=[secret])
    assert _reasons(ignored) == [reason]
    assert all(d.waiver is None for d in result.decisions)
    if novelty is Novelty.NEW:
        assert _by_id(result).resolution is Resolution.BLOCKING
        assert _record(result).rule_id == "gate.secret"
        assert result.would_conclude is Conclusion.FAILURE
    else:
        assert result.findings == (secret,)


@pytest.mark.parametrize(
    ("kind", "reason"), [(WAIVE, "secret_not_waivable"), (APPROVE, "wrong_resolution")]
)
def test_a_secret_whose_resolution_raised_stays_blocking(
    monkeypatch: pytest.MonkeyPatch, kind: ReviewCommandKind, reason: str
) -> None:
    _break_resolve_row(monkeypatch)
    result, ignored = _run(_cmd(kind), findings=[_secret()])
    assert _record(result).rule_id == "gate.error"
    assert _by_id(result).resolution is Resolution.BLOCKING
    assert _record(result).waiver is None
    assert _reasons(ignored) == [reason]
    assert result.would_conclude is Conclusion.FAILURE


def test_the_stage_refuses_a_secret_whatever_the_function_returned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    command = _cmd(WAIVE)

    def accept_all(commands: object, **_: object) -> CommandResolution:
        return CommandResolution(accepted={A: command}, ignored=())

    monkeypatch.setattr(importlib.import_module(GATE_MODULE), "resolve_commands", accept_all)
    result, ignored = _run(command, findings=[_secret()])
    assert _by_id(result).resolution is Resolution.BLOCKING
    assert _record(result).rule_id == "gate.secret"
    assert _record(result).waiver is None
    assert _reasons(ignored) == ["secret_not_waivable"]
    assert result.would_conclude is Conclusion.FAILURE


# ------------------------------------------------------------------ ids


@pytest.mark.parametrize("kind", [APPROVE, WAIVE])
def test_a_command_on_a_pre_existing_finding_is_the_wrong_resolution(
    kind: ReviewCommandKind,
) -> None:
    old = _blocking().model_copy(update={"novelty": Novelty.PRE_EXISTING})
    result, ignored = _run(_cmd(kind), findings=[old])
    assert result.findings == (old,)
    assert _reasons(ignored) == ["wrong_resolution"]
    assert ignored[0]["finding_id"] == A


def test_a_command_on_an_id_the_gate_does_not_hold_is_recorded_without_that_id() -> None:
    result, ignored = _run(_cmd(WAIVE, B, comment=9), findings=[_blocking()])
    assert _by_id(result).resolution is Resolution.BLOCKING
    assert ignored == [
        {
            "stage": "gate",
            "ignored": "command",
            "kind": "waive",
            "approver_id": APPROVER,
            "comment_id": 9,
            "reason": "unknown_finding",
        }
    ]


@pytest.mark.parametrize("kind", [APPROVE, WAIVE])
def test_an_id_held_by_two_findings_resolves_neither(kind: ReviewCommandKind) -> None:
    wanted = Resolution.BLOCKING if kind is WAIVE else Resolution.NEEDS_PERSON
    twin = BY_RESOLUTION[wanted][0]
    result, ignored = _run(_cmd(kind), findings=[_blocking(), twin])
    assert [f.resolution for f in result.findings] == [Resolution.BLOCKING, wanted]
    assert all(d.waiver is None for d in result.decisions)
    assert _reasons(ignored) == ["wrong_resolution"]


@pytest.mark.parametrize(
    ("command", "reason", "names_id"),
    [
        (_cmd(WAIVE, C, by=STRANGER), "not_an_approver", False),
        (_cmd(WAIVE, B, by=STRANGER), "not_an_approver", True),
        (_cmd(WAIVE, A, by=STRANGER), "not_an_approver", True),
        (_cmd(WAIVE, C), "unknown_finding", False),
        (_cmd(WAIVE, B), "secret_not_waivable", True),
        (_cmd(APPROVE, A), "wrong_resolution", True),
    ],
)
def test_the_reasons_are_decided_in_one_order(
    command: ReviewCommand, reason: str, names_id: bool
) -> None:
    old_secret = _secret(B, novelty=Novelty.PRE_EXISTING)
    result, ignored = _run(command, findings=[_blocking(A), old_secret])
    assert _reasons(ignored) == [reason]
    assert ("finding_id" in ignored[0]) is names_id
    assert _by_id(result).resolution is Resolution.BLOCKING


# ------------------------------------------------------------------ several commands


@pytest.mark.parametrize("order", [(3, 5, 8), (8, 5, 3), (5, 3, 8)])
def test_the_lowest_comment_id_wins_whatever_the_input_order(order: tuple[int, ...]) -> None:
    commands = [_cmd(WAIVE, comment=comment) for comment in order]
    result, ignored = _run(*commands, findings=[_blocking()])
    waiver = _record(result).waiver
    assert waiver is not None
    assert waiver.comment_id == 3
    assert waiver.reason == f"{MARKER} for comment 3"
    assert _reasons(ignored) == ["superseded", "superseded"]
    assert [body["comment_id"] for body in ignored] == [c for c in order if c != 3]


def test_a_lower_comment_id_from_a_non_approver_does_not_win() -> None:
    commands = [_cmd(WAIVE, comment=4), _cmd(WAIVE, comment=1, by=STRANGER)]
    result, ignored = _run(*commands, findings=[_blocking()])
    waiver = _record(result).waiver
    assert waiver is not None
    assert (waiver.comment_id, waiver.approver_id) == (4, APPROVER)
    assert _reasons(ignored) == ["not_an_approver"]


def test_of_two_commands_with_one_comment_id_the_first_given_wins() -> None:
    commands = [_cmd(WAIVE, comment=7), _cmd(WAIVE, comment=7, by=SECOND_APPROVER)]
    sink = RecordingAuditSink()
    ctx = _ctx(_enforcing(APPROVER, SECOND_APPROVER), *commands)
    result = _gate(ctx, _blocking(), sink=sink)
    waiver = _record(result).waiver
    assert waiver is not None
    assert waiver.approver_id == APPROVER
    assert [(b["reason"], b["approver_id"]) for b in _ignored(sink)] == [
        ("superseded", SECOND_APPROVER)
    ]


def test_each_command_resolves_its_own_finding() -> None:
    commands = [_cmd(APPROVE, B, comment=2), _cmd(WAIVE, A, comment=1)]
    result, ignored = _run(*commands, findings=[_blocking(A), _person(B), _advisory(C)])
    assert _record(result, A).rule_id == "gate.waived"
    assert _record(result, B).rule_id == "gate.approved"
    assert _record(result, C).rule_id == "gate.sca-other"
    assert [f.resolution for f in result.findings] == [Resolution.ADVISORY] * 3
    assert ignored == []
    assert result.would_conclude is Conclusion.NEUTRAL
    run_checks = {c.name: c.detail for c in result.decisions[-1].checks}
    assert run_checks == {"gate.sca-other": "1", "gate.waived": "1", "gate.approved": "1"}


def test_one_waived_and_one_open_blocking_finding_still_fail_the_run() -> None:
    result, ignored = _run(_cmd(WAIVE, A), findings=[_blocking(A), _blocking(B)])
    assert _by_id(result, A).resolution is Resolution.ADVISORY
    assert _by_id(result, B).resolution is Resolution.BLOCKING
    assert result.would_conclude is Conclusion.FAILURE
    assert result.published_conclusion is Conclusion.FAILURE
    assert ignored == []


# ------------------------------------------------------------------ the event limit


@pytest.mark.parametrize(("given", "left_out"), [(50, 0), (51, 1), (60, 10)])
def test_at_most_fifty_ignored_commands_are_events_and_the_rest_are_counted(
    given: int, left_out: int
) -> None:
    assert MAX_IGNORED_COMMAND_EVENTS == 50
    commands = [_cmd(WAIVE, by=STRANGER, comment=n) for n in range(1, given + 1)]
    result, ignored = _run(*commands, findings=[_blocking()])
    assert _by_id(result).resolution is Resolution.BLOCKING
    each = [body for body in ignored if "comment_id" in body]
    assert [body["comment_id"] for body in each] == list(range(1, 51))
    assert _reasons(each) == ["not_an_approver"] * 50
    rest = [body for body in ignored if "comment_id" not in body]
    if left_out == 0:
        assert rest == []
    else:
        assert rest == [
            {
                "stage": "gate",
                "ignored": "command",
                "reason": "over_event_limit",
                "count": left_out,
            }
        ]
        assert ignored[-1] == rest[0]


def test_an_accepted_command_behind_sixty_refused_ones_still_counts() -> None:
    commands = [_cmd(WAIVE, by=STRANGER, comment=n) for n in range(1, 61)]
    result, ignored = _run(*commands, _cmd(WAIVE, comment=99), findings=[_blocking()])
    assert _record(result).rule_id == "gate.waived"
    assert len(ignored) == 51


# ------------------------------------------------------------------ no manifest


@pytest.mark.parametrize("kind", [APPROVE, WAIVE])
def test_without_a_manifest_nobody_is_an_approver(kind: ReviewCommandKind) -> None:
    sink = RecordingAuditSink()
    finding = _blocking() if kind is WAIVE else _person()
    result = _gate(_ctx(None, _cmd(kind)), finding, sink=sink)
    assert _record(result).waiver is None
    assert _by_id(result).resolution is not Resolution.ADVISORY
    assert _reasons(_ignored(sink)) == ["not_an_approver"]


def test_resolve_commands_with_no_approvers_accepts_nothing() -> None:
    commands = [_cmd(WAIVE, A), _cmd(APPROVE, B)]
    resolved = resolve_commands(
        commands,
        approvers=frozenset(),
        findings=[_blocking(A), _person(B)],
        resolutions={A: Resolution.BLOCKING, B: Resolution.NEEDS_PERSON},
    )
    assert dict(resolved.accepted) == {}
    assert [item.reason for item in resolved.ignored] == [IgnoredReason.NOT_AN_APPROVER] * 2
    assert [item.finding_held for item in resolved.ignored] == [True, True]


# ------------------------------------------------------------------ the reason text


def test_a_reason_is_in_no_event_and_only_in_the_waiver_of_the_accepted_command() -> None:
    commands = [
        _cmd(WAIVE, A, comment=5),
        _cmd(WAIVE, A, comment=6),
        _cmd(WAIVE, A, comment=1, by=STRANGER),
        _cmd(WAIVE, "dddd:0", comment=7),
        _cmd(APPROVE, A, comment=8),
        _cmd(WAIVE, B, comment=9),
        _cmd(APPROVE, C, comment=10),
    ]
    sink = RecordingAuditSink()
    ctx = _ctx(_enforcing(), *commands)
    result = _gate(ctx, _blocking(A), _secret(B), _person(C), sink=sink)
    assert _reasons(_ignored(sink)) == [
        "superseded",
        "not_an_approver",
        "unknown_finding",
        "wrong_resolution",
        "secret_not_waivable",
    ]
    assert len(sink.events) == 5 + 4
    assert all(MARKER not in e.to_stored_json() for e in sink.events)
    with_reason = [d for d in result.decisions if MARKER in d.model_dump_json()]
    assert [d.subject.id for d in with_reason] == [A, C]
    for decided in with_reason:
        assert decided.waiver is not None
        assert MARKER in decided.waiver.reason
        assert MARKER not in decided.model_copy(update={"waiver": None}).model_dump_json()
    assert all(MARKER not in f.model_dump_json() for f in result.findings)


# ------------------------------------------------------------------ shadow mode, end to end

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
UNGUARDED = ADMIN + '\n\n@router.get("/audit")\ndef audit_log():\n    return []\n'
ADMIN_PATH = "zzapp/routes/admin.py"
BASE = {"zzapp/auth/deps.py": DEPS, "zzapp/main.py": MAIN, ADMIN_PATH: ADMIN}
ADMIN_RULE = {"id": "admin", "pattern": "/admin/**", "requires": "zzapp.auth.deps.require_admin"}


def _write(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _shadow_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *commands: ReviewCommand
) -> tuple[GateResultView, RecordingAuditSink]:
    def scan(ctx: ReviewContext, **_: object) -> ScanResult:
        return ScanResult()

    monkeypatch.setattr("crossguard_pipeline.oneshot.stages.scan", scan)
    manifest = Manifest.model_validate(
        {
            "routes": {"rules": [ADMIN_RULE]},
            "gate": {"mode": "shadow", "waiver_approvers": [APPROVER]},
        }
    )
    ctx = ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=manifest,
        head_dir=_write(tmp_path / "head", {**BASE, ADMIN_PATH: UNGUARDED}),
        merge_base_dir=_write(tmp_path / "base", BASE),
        default_branch_dir=_write(tmp_path / "default", BASE),
        changed_files=(ChangedFile(path=ADMIN_PATH, status="modified"),),
        commands=commands,
    )
    sink, github = RecordingAuditSink(), FakeGitHub()
    record = run_review(ctx, skeleton_ports(audit=sink, github=github)).record
    (check_run,) = github.check_runs
    (violation,) = [f for f in record.findings if f.kind is FindingKind.ROUTE_AUTH_VIOLATION]
    view = GateResultView(
        would_conclude=record.would_conclude,
        published=record.published_conclusion,
        check_run=check_run.conclusion,
        run_decision=record.decisions[-1],
        violation=violation,
    )
    return view, sink


class GateResultView:
    def __init__(
        self,
        *,
        would_conclude: Conclusion,
        published: Conclusion,
        check_run: Conclusion | None,
        run_decision: DecisionRecord,
        violation: Finding,
    ) -> None:
        self.would_conclude = would_conclude
        self.published = published
        self.check_run = check_run
        self.run_decision = run_decision
        self.violation = violation


def test_shadow_mode_publishes_neutral_and_records_what_the_gate_would_conclude(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    view, sink = _shadow_run(tmp_path, monkeypatch)
    assert view.violation.resolution is Resolution.BLOCKING
    assert view.would_conclude is Conclusion.FAILURE
    assert view.published is Conclusion.NEUTRAL
    assert view.check_run is Conclusion.NEUTRAL
    assert view.run_decision.subject.kind is SubjectKind.RUN
    assert view.run_decision.decision is Conclusion.FAILURE
    (event,) = [e for e in sink.events if e.event_id == view.run_decision.audit_event_id]
    assert event.body["shadow"] is True
    assert event.body["would_conclude"] == "failure"
    assert event.body["published_conclusion"] == "neutral"


def test_in_shadow_mode_a_waiver_changes_what_the_gate_would_conclude(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, _ = _shadow_run(tmp_path, monkeypatch)
    command = _cmd(WAIVE, first.violation.finding_id)
    view, sink = _shadow_run(tmp_path, monkeypatch, command)
    assert view.violation.resolution is Resolution.ADVISORY
    assert view.would_conclude is Conclusion.NEUTRAL
    assert view.published is Conclusion.NEUTRAL
    assert view.check_run is Conclusion.NEUTRAL
    assert view.run_decision.decision is Conclusion.NEUTRAL
    (event,) = [e for e in sink.events if e.event_id == view.run_decision.audit_event_id]
    assert event.body["shadow"] is True
    assert event.body["would_conclude"] == "neutral"
