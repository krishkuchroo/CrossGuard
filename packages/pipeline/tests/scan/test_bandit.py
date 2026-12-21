"""Bandit over explicit Python targets, replayed from recordings of the pinned tool."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

from crossguard_contracts import FindingKind
from crossguard_pipeline.scanning import (
    FileEvidence,
    ReplayRunner,
    RunResult,
    RunStatus,
    ScanConfig,
    Scanner,
    ScannerRun,
    ToolCall,
    case_context,
    materialize_case,
)
from crossguard_pipeline.scanning.bandit import (
    NO_METRICS,
    PARSE_ERROR,
    bandit_skips,
    parse_bandit,
)
from crossguard_pipeline.scanning.replay import secret_value
from crossguard_pipeline.stages import scan, scan_one
from crossguard_pipeline.types import ReviewContext

RECORDINGS = Path(__file__).resolve().parent.parent / "fixtures" / "recordings"
FINDINGS = RECORDINGS / "python_findings"
COVERAGE = RECORDINGS / "python_coverage"
NO_EXTRA_RULES = ScanConfig(semgrep_rule_dirs=())


def _ctx(case_dir: Path, tmp_path: Path) -> ReviewContext:
    case = materialize_case(case_dir, tmp_path / "case")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(exist_ok=True)
    return case_context(case, artifact_dir=artifacts)


def _bandit(ctx: ReviewContext, case_dir: Path) -> tuple[ScannerRun, ReplayRunner]:
    replay = ReplayRunner(case_dir)
    config = dataclasses.replace(NO_EXTRA_RULES, runner=replay)
    return scan_one(ctx, Scanner.BANDIT, config=config), replay


class _Capture:
    def __init__(self) -> None:
        self.calls: list[ToolCall] = []
        self.ini = ""

    def __call__(self, call: ToolCall) -> RunResult:
        self.calls.append(call)
        self.ini = (call.cwd.parent / "trusted" / "bandit.ini").read_text()
        return RunResult(exit_code=None, not_found=True)


def _argv(ctx: ReviewContext) -> tuple[list[str], str, str]:
    capture = _Capture()
    run = scan_one(ctx, Scanner.BANDIT, config=dataclasses.replace(NO_EXTRA_RULES, runner=capture))
    assert run.head is not None and run.head.status is RunStatus.TOOL_ERROR
    call = next(c for c in capture.calls if "--json-output" not in c.argv)
    return list(call.argv), str(call.cwd.parent), capture.ini


def test_argv_uses_explicit_targets_and_a_trusted_ini(tmp_path: Path) -> None:
    ctx = _ctx(FINDINGS, tmp_path)
    assert ctx.head_dir is not None
    (ctx.head_dir / ".bandit").write_text("[bandit]\nskips = B301,B403\nexclude_dirs = app\n")
    argv, root, ini = _argv(ctx)
    assert argv == [
        "bandit",
        "-q",
        "-f",
        "sarif",
        "--ignore-nosec",
        "-x",
        "/nonexistent-crossguard-exclude",
        "--ini",
        f"{root}/trusted/bandit.ini",
        "-o",
        f"{root}/out/head-bandit-0.sarif.json",
        "tree/app/handlers.py",
        "tree/tests/helper.py",
        "tree/tests/shared.py",
    ]
    assert ini == "[bandit]\n"
    assert "-r" not in argv and "-c" not in argv


def test_default_branch_skips_reach_the_argv(tmp_path: Path) -> None:
    ctx = _ctx(FINDINGS, tmp_path)
    default = tmp_path / "default"
    default.mkdir()
    (default / ".bandit").write_text("[bandit]\nskips = B101,B404\n")
    argv, _, _ = _argv(dataclasses.replace(ctx, default_branch_dir=default))
    assert argv[9:11] == ["-s", "B101,B404"]
    assert argv.index("-s") < argv.index("-o")


def test_bandit_skips_reads_the_default_branch_only(tmp_path: Path) -> None:
    assert bandit_skips(None) == ()
    default = tmp_path / "default"
    default.mkdir()
    assert bandit_skips(default) == ()
    (default / ".bandit").write_text("[bandit]\nskips = B101,B404\nexclude_dirs = tests\n")
    assert bandit_skips(default) == ("B101", "B404")
    (default / "pyproject.toml").write_text(
        '[tool.bandit]\nskips = ["B603", "bogus", "B1010", "B101"]\nexclude_dirs = ["app"]\n'
    )
    assert bandit_skips(default) == ("B101", "B404", "B603")
    (default / ".bandit").write_text("not an ini file [[[\n")
    (default / "pyproject.toml").write_text("not = [toml\n")
    assert bandit_skips(default) == ()
    linked = tmp_path / "linked"
    linked.mkdir()
    (linked / ".bandit").symlink_to(tmp_path / "default" / ".bandit")
    assert bandit_skips(linked) == ()


def test_recorded_findings_ignore_nosec(tmp_path: Path) -> None:
    ctx = _ctx(FINDINGS, tmp_path)
    run, replay = _bandit(ctx, FINDINGS)
    assert replay.mismatches == []
    assert run.head is not None and run.head.status is RunStatus.OK
    assert run.head.version == "1.9.4"
    found = {(r.file, r.lines[0] if r.lines else 0, r.rule_id): r for r in run.head.results}
    nosec = found[("app/handlers.py", 16, "B602")]
    assert (nosec.tool_rating, nosec.cwes) == ("high", ("CWE-78",))
    for key in (
        ("app/handlers.py", 12, "B301"),
        ("tests/shared.py", 5, "B301"),
        ("tests/helper.py", 5, "B301"),
    ):
        assert (found[key].tool_rating, found[key].cwes) == ("medium", ("CWE-502",))
    assert ("app/handlers.py", 8, "B105") in found
    for raw in run.head.results:
        assert raw.sarif_ref is not None and "#/runs/0/results/" in raw.sarif_ref
        assert raw.tool_rating == raw.tool_rating.lower()
        assert all(c.startswith("CWE-") for c in raw.cwes)
    assert {e.path: e.analysed for e in run.head.evidence} == {
        "app/handlers.py": True,
        "tests/helper.py": True,
        "tests/shared.py": True,
    }


def test_recorded_coverage_case_evidence(tmp_path: Path) -> None:
    ctx = _ctx(COVERAGE, tmp_path)
    run, replay = _bandit(ctx, COVERAGE)
    assert replay.mismatches == []
    assert run.head is not None and run.head.status is RunStatus.OK
    evidence = {e.path: e for e in run.head.evidence}
    for path in ("syntax/broken.py", "syntax/lazy.py", "syntax/tstring.py"):
        assert evidence[path] == FileEvidence(path, False, PARSE_ERROR), path
    for path in (".tox/a.py", ".eggs/b.py", "scripts/tool.pyw", "scripts/runner"):
        assert evidence[path].analysed, path


def test_no_password_value_in_recordings_or_findings(tmp_path: Path) -> None:
    value = secret_value("password")
    for path in RECORDINGS.rglob("*"):
        if path.is_file():
            assert value.encode() not in path.read_bytes(), path
    ctx = _ctx(FINDINGS, tmp_path)
    result = scan(ctx, config=dataclasses.replace(NO_EXTRA_RULES, runner=ReplayRunner(FINDINGS)))
    b105 = [f for f in result.findings if f.rule_id == "B105"]
    assert len(b105) == 1
    assert b105[0].kind is FindingKind.SCANNER_FINDING
    for finding in result.findings:
        text = finding.model_dump_json()
        assert value not in text
        assert "PASSWORD" not in text and "pickle.loads" not in text


def _sarif(*, successful: bool) -> str:
    run: dict[str, object] = {
        "tool": {"driver": {"version": "1.9.4", "rules": []}},
        "properties": {"metrics": {"_totals": {}, "./tree/a.py": {}}},
        "invocations": [{"executionSuccessful": successful}],
        "results": [],
    }
    return json.dumps({"runs": [run]})


def test_parse_bandit_without_metrics_is_no_evidence() -> None:
    parsed = parse_bandit(_sarif(successful=True), targets=["tree/a.py", "tree/b.py"])
    assert parsed.evidence == (
        FileEvidence("tree/a.py", True),
        FileEvidence("tree/b.py", False, NO_METRICS),
    )
    assert not parsed.scan_error
    assert parse_bandit(_sarif(successful=False)).scan_error
