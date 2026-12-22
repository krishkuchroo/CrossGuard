"""What the id of a policy finding is bound to: the head content it is about."""

from __future__ import annotations

import dataclasses
import hashlib
import importlib
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from crossguard_contracts import (
    Conclusion,
    FindingClass,
    FindingKind,
    FindingSource,
    Manifest,
    Novelty,
    Resolution,
    ReviewCommand,
    ReviewCommandKind,
    RunRecord,
    Severity,
)
from crossguard_pipeline import ChangedFile, PullRequestRef, ReviewContext, ScanResult, run_review
from crossguard_pipeline.analysis.pysource import (
    enclosing_function,
    parse_module,
    scope_spans,
    split_lines,
)
from crossguard_pipeline.conformance.policy import manifest_check_pending
from crossguard_pipeline.conformance.protected import protected_file_pending
from crossguard_pipeline.scanning import (
    BOUND_KINDS,
    RawResult,
    ReplayRunner,
    RunResult,
    ScanConfig,
    Scanner,
    ScannerRun,
    ToolCall,
    ToolRun,
    bind_to_head,
    case_context,
    fingerprint,
    materialize_case,
    snippet_digest,
)
from crossguard_pipeline.scanning.findings import PendingFinding, build_findings, policy_pending
from crossguard_pipeline.scanning.fs import UnsafePathError, digest_regular
from crossguard_pipeline.scanning.model import RunStatus, Side
from crossguard_pipeline.stages import assemble_scan, manifest_checks, scan
from crossguard_testkit import FakeGitHub, RecordingAuditSink, skeleton_ports
from crossguard_testkit.fixtures import load_webhook

HEAD_A, HEAD_B = "a" * 40, "b" * 40
MCP = ".mcp.json"
RECORDINGS = Path(__file__).resolve().parent.parent / "fixtures" / "recordings"
FINDINGS_CASE = RECORDINGS / "python_findings"
NO_EXTRA_RULES = ScanConfig(semgrep_rule_dirs=())
NOT_BOUND = {
    FindingKind.ROUTE_AUTH_VIOLATION,
    FindingKind.SCANNER_FINDING,
    FindingKind.MANIFEST_MISSING,
    FindingKind.MANIFEST_INVALID,
    FindingKind.ANALYSIS_NOT_OBTAINED,
}


def _write(root: Path, files: Mapping[str, bytes]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, data in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    return root


def _bound_id(pending: PendingFinding, head_dir: Path | None, head_sha: str = HEAD_A) -> str:
    (finding,) = build_findings(bind_to_head([pending], head_dir=head_dir, head_sha=head_sha))
    return finding.finding_id


def _protected(change: ChangedFile) -> PendingFinding:
    (pending,) = protected_file_pending(Manifest(), (change,))
    assert pending.kind is FindingKind.PROTECTED_FILE_CHANGED
    return pending


def _mcp_id(
    root: Path, content: bytes, *, mode: int = 0o644, head_sha: str = HEAD_A, other: bytes = b"x"
) -> str:
    head = _write(root, {MCP: content, "README.md": other})
    (head / MCP).chmod(mode)
    return _bound_id(_protected(ChangedFile(path=MCP, status="modified")), head, head_sha)


# ------------------------------------------------------------------ bound to the file's bytes


def test_a_changed_protected_file_keeps_its_id_on_the_same_content(tmp_path: Path) -> None:
    first = _mcp_id(tmp_path / "one", b'{"mcpServers": {}}\n')
    assert _mcp_id(tmp_path / "two", b'{"mcpServers": {}}\n') == first
    unrelated = _mcp_id(tmp_path / "three", b'{"mcpServers": {}}\n', head_sha=HEAD_B, other=b"y")
    assert unrelated == first


def test_one_changed_byte_or_the_executable_bit_gives_another_id(tmp_path: Path) -> None:
    first = _mcp_id(tmp_path / "one", b'{"mcpServers": {}}\n')
    assert _mcp_id(tmp_path / "two", b'{"mcpServers": {}} \n') != first
    assert _mcp_id(tmp_path / "three", b'{"mcpServers": {}}\n', mode=0o755) != first


# ------------------------------------------------------------------ bound to the head commit


def _removed(root: Path) -> tuple[PendingFinding, Path | None]:
    return _protected(ChangedFile(path=MCP, status="removed")), _write(root, {"README.md": b"x"})


def _symlink(root: Path) -> tuple[PendingFinding, Path | None]:
    head = _write(root, {"real.json": b"{}"})
    (head / MCP).symlink_to("real.json")
    return _protected(ChangedFile(path=MCP, status="modified")), head


def _old_name(root: Path) -> tuple[PendingFinding, Path | None]:
    change = ChangedFile(path="tools/mcp.json", status="renamed", previous_path=MCP)
    return _protected(change), _write(root, {"tools/mcp.json": b"{}"})


def _no_file(root: Path) -> tuple[PendingFinding, Path | None]:
    pending = policy_pending(FindingKind.TOOL_ERROR, tool="semgrep", rule_id="exit-code")
    return pending, _write(root, {"README.md": b"x"})


def _no_checkout(root: Path) -> tuple[PendingFinding, Path | None]:
    del root
    return _protected(ChangedFile(path=MCP, status="modified")), None


HEAD_BOUND = {
    "removed": _removed,
    "symlink": _symlink,
    "old-name-of-a-rename": _old_name,
    "no-file": _no_file,
    "no-head-checkout": _no_checkout,
}


@pytest.mark.parametrize("case", list(HEAD_BOUND))
def test_without_a_regular_file_at_the_head_the_id_follows_the_head_commit(
    tmp_path: Path, case: str
) -> None:
    pending, head = HEAD_BOUND[case](tmp_path / "head")
    assert pending.file == (None if case == "no-file" else MCP)
    first = _bound_id(pending, head, HEAD_A)
    assert _bound_id(pending, head, HEAD_A) == first
    assert _bound_id(pending, head, HEAD_B) != first
    (unbound,) = build_findings([pending])
    assert unbound.finding_id != first


# ------------------------------------------------------------------ which kinds


def _pending_of(kind: FindingKind) -> PendingFinding:
    if kind is FindingKind.SCANNER_FINDING:
        return PendingFinding(
            fingerprint=fingerprint("bandit", "B301", "a.txt", snippet_digest([b"x"])),
            source=FindingSource.SCANNER,
            finding_class=FindingClass.SAST,
            kind=kind,
            tool="bandit",
            rule_id="B301",
            severity=Severity.HIGH,
            novelty=Novelty.NEW,
            file="a.txt",
        )
    return manifest_check_pending(kind, "rule", f"{kind.value}:canonical", file="a.txt")


def test_the_bound_kinds_are_the_nine_of_the_decision() -> None:
    assert len(BOUND_KINDS) == 9
    assert set(FindingKind) - BOUND_KINDS == NOT_BOUND | {FindingKind.LLM_NET_NEW}


@pytest.mark.parametrize("kind", sorted(BOUND_KINDS))
def test_each_bound_kind_changes_its_fingerprint_and_nothing_else(
    tmp_path: Path, kind: FindingKind
) -> None:
    head = _write(tmp_path, {"a.txt": b"one\n"})
    pending = _pending_of(kind)
    (bound,) = bind_to_head([pending], head_dir=head, head_sha=HEAD_A)
    assert bound.fingerprint != pending.fingerprint
    assert dataclasses.replace(bound, fingerprint=pending.fingerprint) == pending
    (again,) = bind_to_head([pending], head_dir=head, head_sha=HEAD_B)
    assert again == bound
    (head / "a.txt").write_bytes(b"two\n")
    (edited,) = bind_to_head([pending], head_dir=head, head_sha=HEAD_A)
    assert edited.fingerprint != bound.fingerprint


@pytest.mark.parametrize("kind", sorted(NOT_BOUND))
def test_every_other_kind_comes_back_unchanged(tmp_path: Path, kind: FindingKind) -> None:
    head = _write(tmp_path, {"a.txt": b"one\n"})
    pending = _pending_of(kind)
    assert bind_to_head([pending], head_dir=head, head_sha=HEAD_A) == [pending]
    assert bind_to_head([pending], head_dir=None, head_sha=HEAD_B) == [pending]


def test_a_path_that_cannot_be_opened_is_bound_to_the_head_commit(tmp_path: Path) -> None:
    head = _write(tmp_path, {"a.txt": b"one\n"})
    for odd in ("../a.txt", "a\x00.txt", "a\ud800.txt"):
        pending = manifest_check_pending(
            FindingKind.PROTECTED_FILE_CHANGED, "rule", "canonical", file=odd
        )
        (first,) = bind_to_head([pending], head_dir=head, head_sha=HEAD_A)
        (second,) = bind_to_head([pending], head_dir=head, head_sha=HEAD_B)
        assert first.fingerprint != second.fingerprint != pending.fingerprint


# ------------------------------------------------------------------ the digest


def test_a_file_larger_than_one_read_chunk_hashes_to_the_sha256_of_its_bytes(
    tmp_path: Path,
) -> None:
    data = bytes(range(256)) * 4097 + b"tail"
    assert len(data) > 1 << 20
    _write(tmp_path, {"big.bin": data, "dir/small.sh": b"#!/bin/sh\n"})
    assert digest_regular(tmp_path, "big.bin") == (hashlib.sha256(data).hexdigest(), False)
    (tmp_path / "dir" / "small.sh").chmod(0o744)
    assert digest_regular(tmp_path, "dir/small.sh") == (
        hashlib.sha256(b"#!/bin/sh\n").hexdigest(),
        True,
    )


def test_the_digest_refuses_what_read_regular_refuses(tmp_path: Path) -> None:
    _write(tmp_path, {"real.txt": b"x"})
    (tmp_path / "link.txt").symlink_to("real.txt")
    for rel in ("link.txt", "absent.txt", "../real.txt", "real.txt/x"):
        with pytest.raises(UnsafePathError):
            digest_regular(tmp_path, rel)


# ------------------------------------------------------------------ through the scan stage

PR = PullRequestRef(
    repo="example/binding",
    repo_id=1,
    pr_number=1,
    head_sha=HEAD_A,
    base_sha="0" * 40,
    base_ref="main",
    head_repo_id=1,
    author_id=1,
    installation_id=1,
)


def _not_found(call: ToolCall) -> RunResult:
    del call
    return RunResult(exit_code=None, not_found=True)


def _suppression_id(root: Path, tail: bytes, head_sha: str = HEAD_A) -> str:
    source = b"import pickle\n\n\ndef load(data):\n    return pickle.loads(data)  # nosec\n" + tail
    head = _write(root / "head", {"app/x.py": source})
    artifacts = root / "artifacts"
    artifacts.mkdir()
    ctx = ReviewContext(
        pr=dataclasses.replace(PR, head_sha=head_sha),
        manifest=None,
        head_dir=head,
        merge_base_dir=_write(root / "base", {}),
        changed_files=(ChangedFile(path="app/x.py", status="added"),),
        artifact_dir=artifacts,
    )
    result = scan(ctx, config=dataclasses.replace(NO_EXTRA_RULES, runner=_not_found))
    (added,) = [f for f in result.findings if f.kind is FindingKind.SUPPRESSION_ADDED]
    assert (added.rule_id, added.file) == ("inline-nosec", "app/x.py")
    return added.finding_id


def test_an_added_suppression_gets_another_id_when_its_file_changes(tmp_path: Path) -> None:
    first = _suppression_id(tmp_path / "one", b"")
    assert _suppression_id(tmp_path / "two", b"", head_sha=HEAD_B) == first
    assert _suppression_id(tmp_path / "three", b"\n\ndef other():\n    return 1\n") != first


def _replayed(tmp_path: Path, name: str) -> ScanResult:
    case = materialize_case(FINDINGS_CASE, tmp_path / name / "case")
    artifacts = tmp_path / name / "artifacts"
    artifacts.mkdir()
    replay = ReplayRunner(FINDINGS_CASE)
    config = dataclasses.replace(NO_EXTRA_RULES, runner=replay)
    result = scan(case_context(case, artifact_dir=artifacts), config=config)
    assert replay.mismatches == []
    return result


def test_scanner_findings_of_a_recorded_case_keep_their_fingerprints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    after = _replayed(tmp_path, "bound")

    def unbound(pending: Sequence[PendingFinding], **_: object) -> list[PendingFinding]:
        return list(pending)

    stage = importlib.import_module("crossguard_pipeline.stages.scan")
    monkeypatch.setattr(stage, "bind_to_head", unbound)
    before = _replayed(tmp_path, "unbound")

    def of_scanners(result: ScanResult) -> list[tuple[str, str, str | None, str, str]]:
        return sorted(
            (f.tool, f.rule_id, f.file, f.fingerprint, f.finding_id)
            for f in result.findings
            if f.kind is FindingKind.SCANNER_FINDING
        )

    def of_bound_kinds(result: ScanResult) -> list[tuple[str, str | None, str]]:
        return sorted(
            (f.rule_id, f.file, f.fingerprint) for f in result.findings if f.kind in BOUND_KINDS
        )

    assert of_scanners(after)
    assert of_scanners(after) == of_scanners(before)
    assert len(of_bound_kinds(after)) == len(of_bound_kinds(before)) > 0
    assert all(a != b for a, b in zip(of_bound_kinds(after), of_bound_kinds(before), strict=True))


# ------------------------------------------------------------------ through the manifest checks


def _stage_mcp_id(
    root: Path, content: bytes, *, mode: int = 0o644, head_sha: str = HEAD_A, other: bytes = b"x"
) -> str:
    head = _write(root / "head", {MCP: content, "README.md": other})
    (head / MCP).chmod(mode)
    ctx = ReviewContext(
        pr=dataclasses.replace(PR, head_sha=head_sha),
        manifest=Manifest(),
        head_dir=head,
        merge_base_dir=_write(root / "base", {}),
        default_branch_dir=_write(root / "default", {}),
        changed_files=(ChangedFile(path=MCP, status="added"),),
    )
    (finding,) = [f for f in manifest_checks(ctx) if f.kind is FindingKind.PROTECTED_FILE_CHANGED]
    assert finding.file == MCP
    return finding.finding_id


def test_the_manifest_check_stage_binds_a_changed_protected_file(tmp_path: Path) -> None:
    first = _stage_mcp_id(tmp_path / "one", b'{"mcpServers": {}}\n')
    assert _stage_mcp_id(tmp_path / "two", b'{"mcpServers": {}}\n') == first
    moved_on = _stage_mcp_id(
        tmp_path / "three", b'{"mcpServers": {}}\n', head_sha=HEAD_B, other=b"y"
    )
    assert moved_on == first
    assert _stage_mcp_id(tmp_path / "four", b'{"mcpServers": {}} \n') != first
    assert _stage_mcp_id(tmp_path / "five", b'{"mcpServers": {}}\n', mode=0o755) != first


def _mcp_review(
    root: Path,
    content: str,
    *commands: ReviewCommand,
    head_sha: str,
    attempt: int,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[RunRecord, RecordingAuditSink, Conclusion | None]:
    def stage(ctx: ReviewContext, **_: object) -> ScanResult:
        return ScanResult()

    monkeypatch.setattr("crossguard_pipeline.oneshot.stages.scan", stage)
    manifest = Manifest.model_validate(
        {"gate": {"mode": "enforce", "waiver_approvers": [APPROVER]}}
    )
    pr = PullRequestRef.from_pull_request_event(load_webhook(), attempt=attempt)
    ctx = ReviewContext(
        pr=dataclasses.replace(pr, head_sha=head_sha),
        manifest=manifest,
        head_dir=_write(root / "head", _text({MCP: content})),
        merge_base_dir=_write(root / "base", {}),
        default_branch_dir=_write(root / "default", {}),
        changed_files=(ChangedFile(path=MCP, status="added"),),
        commands=commands,
    )
    sink, github = RecordingAuditSink(), FakeGitHub()
    record = run_review(ctx, skeleton_ports(audit=sink, github=github)).record
    (check_run,) = github.check_runs
    return record, sink, check_run.conclusion


def test_an_approval_stops_counting_when_the_file_is_edited_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def protected(record: RunRecord) -> tuple[str, Resolution | None]:
        (finding,) = [f for f in record.findings if f.kind is FindingKind.PROTECTED_FILE_CHANGED]
        return finding.finding_id, finding.resolution

    harmless, hostile = '{"mcpServers": {}}\n', '{"mcpServers": {"x": {"command": "sh"}}}\n'
    first, _, published = _mcp_review(
        tmp_path / "one", harmless, head_sha=HEAD_A, attempt=1, monkeypatch=monkeypatch
    )
    finding_id, resolution = protected(first)
    assert (resolution, published) == (Resolution.NEEDS_PERSON, Conclusion.ACTION_REQUIRED)
    approval = ReviewCommand(
        kind=ReviewCommandKind.APPROVE,
        finding_id=finding_id,
        approver_id=APPROVER,
        reason="a harmless edit",
        comment_id=1,
    )
    again, sink, published = _mcp_review(
        tmp_path / "two", harmless, approval, head_sha=HEAD_A, attempt=2, monkeypatch=monkeypatch
    )
    assert protected(again) == (finding_id, Resolution.ADVISORY)
    assert published is Conclusion.NEUTRAL
    assert [e.body for e in sink.events if e.body.get("ignored") == "command"] == []
    later, sink, published = _mcp_review(
        tmp_path / "three", hostile, approval, head_sha=HEAD_B, attempt=1, monkeypatch=monkeypatch
    )
    assert protected(later)[0] != finding_id
    assert protected(later)[1] is Resolution.NEEDS_PERSON
    assert all(d.waiver is None for d in later.decisions)
    assert published is Conclusion.ACTION_REQUIRED
    ignored = [e.body for e in sink.events if e.body.get("ignored") == "command"]
    assert [body["reason"] for body in ignored] == ["unknown_finding"]
    assert "finding_id" not in ignored[0]


# ------------------------------------------------------------------ stated gaps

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
BASE = {"zzapp/auth/deps.py": DEPS, "zzapp/main.py": MAIN, ADMIN_PATH: ADMIN}
ADMIN_RULE = {"id": "admin", "pattern": "/admin/**", "requires": "zzapp.auth.deps.require_admin"}
APPROVER = 1001
LOADERS = "app/loaders.py"
FLAGGED = "    return pickle.loads(data)\n"


def _unguarded(body: str) -> str:
    return ADMIN + f'\n\n@router.get("/audit")\ndef audit_log():\n    return {body}\n'


def _loaders(*, flagged_in: str) -> str:
    functions = [
        f"def {name}(data):\n" + (FLAGGED if name == flagged_in else "    return data\n")
        for name in ("load_a", "load_b")
    ]
    return "import pickle\n\n\n" + "\n\n".join(functions)


def _text(files: Mapping[str, str]) -> dict[str, bytes]:
    return {rel: text.encode("utf-8") for rel, text in files.items()}


def _review(
    root: Path,
    head: Mapping[str, str],
    changed: str,
    *commands: ReviewCommand,
    head_sha: str,
    monkeypatch: pytest.MonkeyPatch,
    scanned: bool = False,
) -> RunRecord:
    def stage(ctx: ReviewContext, **_: object) -> ScanResult:
        return assemble_scan(ctx, [_bandit_run(ctx)]) if scanned else ScanResult()

    monkeypatch.setattr("crossguard_pipeline.oneshot.stages.scan", stage)
    manifest = Manifest.model_validate(
        {
            "routes": {"rules": [ADMIN_RULE]},
            "gate": {"mode": "enforce", "waiver_approvers": [APPROVER]},
        }
    )
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    ctx = ReviewContext(
        pr=dataclasses.replace(pr, head_sha=head_sha),
        manifest=manifest,
        head_dir=_write(root / "head", _text(head)),
        merge_base_dir=_write(root / "base", _text(BASE)),
        default_branch_dir=_write(root / "default", _text(BASE)),
        changed_files=(ChangedFile(path=changed, status="modified"),),
        commands=commands,
    )
    ports = skeleton_ports(audit=RecordingAuditSink(), github=FakeGitHub())
    return run_review(ctx, ports).record


def _bandit_run(ctx: ReviewContext) -> ScannerRun:
    """What Bandit's adapter gives for the one ``pickle.loads`` line of the head file."""
    assert ctx.head_dir is not None
    source = (ctx.head_dir / LOADERS).read_bytes()
    lines = split_lines(source, python=True)
    number = next(n for n, line in enumerate(lines, start=1) if b"pickle.loads" in line)
    tree = parse_module(source)
    assert tree is not None
    result = RawResult(
        scanner=Scanner.BANDIT,
        rule_id="B301",
        finding_class=FindingClass.SAST,
        file=LOADERS,
        lines=(number, number),
        column=0,
        cwes=("CWE-502",),
        tool_rating="MEDIUM",
        fingerprint=fingerprint("bandit", "B301", LOADERS, snippet_digest([lines[number - 1]])),
        sarif_ref=None,
        enclosing_function=enclosing_function(scope_spans(tree), number),
    )
    head = ToolRun(
        scanner=Scanner.BANDIT,
        side=Side.HEAD,
        status=RunStatus.OK,
        reason="",
        version=None,
        targets=(LOADERS,),
        results=(result,),
    )
    return ScannerRun(scanner=Scanner.BANDIT, head=head, base=None, base_unavailable="test")


def _waive(finding_id: str) -> ReviewCommand:
    return ReviewCommand(
        kind=ReviewCommandKind.WAIVE,
        finding_id=finding_id,
        approver_id=APPROVER,
        reason="accepted as it was shown",
        comment_id=1,
    )


@pytest.mark.xfail(
    strict=True,
    reason="known bypass: a waived route violation stays waived when a later push changes "
    "the handler's body",
)
def test_a_waiver_of_a_route_violation_lapses_when_the_handlers_body_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Waits for a contract question: a head commit on ``ReviewCommand``.

    The fingerprint of a route violation holds no handler body, because the
    differential compares it between the head and the merge base. A command
    names a finding by id alone, so the waiver given for one body still counts
    for the next.
    """

    def violation(record: RunRecord) -> tuple[str, Resolution | None]:
        (finding,) = [
            f
            for f in record.findings
            if f.kind is FindingKind.ROUTE_AUTH_VIOLATION and f.novelty is Novelty.NEW
        ]
        return finding.finding_id, finding.resolution

    first = _review(
        tmp_path / "one",
        {**BASE, ADMIN_PATH: _unguarded("[]")},
        ADMIN_PATH,
        head_sha=HEAD_A,
        monkeypatch=monkeypatch,
    )
    finding_id, _ = violation(first)
    second = _review(
        tmp_path / "two",
        {**BASE, ADMIN_PATH: _unguarded("list(open('/etc/passwd'))")},
        ADMIN_PATH,
        _waive(finding_id),
        head_sha=HEAD_B,
        monkeypatch=monkeypatch,
    )
    assert violation(second)[1] is Resolution.BLOCKING


@pytest.mark.xfail(
    strict=True,
    reason="known bypass: a waived scanner finding stays waived when a later push moves "
    "the flagged line to another function",
)
def test_a_waiver_of_a_scanner_finding_lapses_when_its_line_moves_to_another_function(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Waits for a contract question: a head commit on ``ReviewCommand``.

    A scanner finding's fingerprint holds the tool, the rule, the file and the
    flagged lines, not the function they are in. The same line in another
    function of the file has the same id, so the waiver still counts.
    """

    def flagged(record: RunRecord) -> tuple[str, str | None, Resolution | None]:
        (finding,) = [f for f in record.findings if f.kind is FindingKind.SCANNER_FINDING]
        return finding.finding_id, finding.enclosing_function, finding.resolution

    first = _review(
        tmp_path / "one",
        {**BASE, LOADERS: _loaders(flagged_in="load_a")},
        LOADERS,
        head_sha=HEAD_A,
        monkeypatch=monkeypatch,
        scanned=True,
    )
    finding_id, function, _ = flagged(first)
    second = _review(
        tmp_path / "two",
        {**BASE, LOADERS: _loaders(flagged_in="load_b")},
        LOADERS,
        _waive(finding_id),
        head_sha=HEAD_B,
        monkeypatch=monkeypatch,
        scanned=True,
    )
    assert (function, flagged(second)[1]) == ("load_a", "load_b")
    assert flagged(second)[2] is Resolution.BLOCKING
