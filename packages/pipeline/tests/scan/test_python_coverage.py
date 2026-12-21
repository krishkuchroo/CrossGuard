"""Every changed Python file needs positive evidence from Semgrep and Bandit;
severities come from the map with the production import closure."""

from __future__ import annotations

import dataclasses
from pathlib import Path

from crossguard_contracts import (
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    Novelty,
    Severity,
)
from crossguard_pipeline.scanning import (
    ReplayRunner,
    RunResult,
    ScanConfig,
    Scanner,
    ToolCall,
    case_context,
    materialize_case,
)
from crossguard_pipeline.stages import assemble_scan, scan, scan_one
from crossguard_pipeline.types import ChangedFile, ReviewContext, ScanResult

RECORDINGS = Path(__file__).resolve().parent.parent / "fixtures" / "recordings"
FINDINGS = RECORDINGS / "python_findings"
COVERAGE = RECORDINGS / "python_coverage"
NO_EXTRA_RULES = ScanConfig(semgrep_rule_dirs=())


def _ctx(case_dir: Path, tmp_path: Path) -> ReviewContext:
    case = materialize_case(case_dir, tmp_path / "case")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(exist_ok=True)
    return case_context(case, artifact_dir=artifacts)


def _scan(ctx: ReviewContext, case_dir: Path) -> ScanResult:
    replay = ReplayRunner(case_dir)
    result = scan(ctx, config=dataclasses.replace(NO_EXTRA_RULES, runner=replay))
    assert replay.mismatches == []
    return result


def _not_analysed(result: ScanResult) -> list[Finding]:
    return [f for f in result.findings if f.kind is FindingKind.FILE_NOT_ANALYSED]


def _assert_coverage(finding: Finding) -> None:
    assert finding.source is FindingSource.COVERAGE
    assert finding.finding_class is FindingClass.POLICY
    assert finding.novelty is Novelty.NEW
    assert finding.file is not None


def test_files_without_evidence_are_file_not_analysed(tmp_path: Path) -> None:
    result = _scan(_ctx(COVERAGE, tmp_path), COVERAGE)
    gaps = _not_analysed(result)
    for finding in gaps:
        _assert_coverage(finding)
    assert {(f.file, f.tool) for f in gaps} == {
        ("syntax/broken.py", "bandit"),
        ("syntax/lazy.py", "semgrep"),
        ("syntax/lazy.py", "bandit"),
        ("syntax/tstring.py", "bandit"),
    }
    rules = {(f.file, f.tool): f.rule_id for f in gaps}
    assert rules[("syntax/broken.py", "bandit")] == "bandit-parse-error"
    assert rules[("syntax/lazy.py", "semgrep")] in ("semgrep-skipped", "semgrep-error")
    assert not [f for f in result.findings if f.kind is FindingKind.TOOL_ERROR]


def test_ledger_lists_analysing_and_failing_tools(tmp_path: Path) -> None:
    result = _scan(_ctx(COVERAGE, tmp_path), COVERAGE)
    ledger = {e.file: e for e in result.coverage}
    assert ledger["syntax/broken.py"].scanned_by == ("gitleaks", "semgrep")
    assert ledger["syntax/broken.py"].skipped_by == ("bandit",)
    assert "bandit did not analyse this file: bandit-parse-error" in ledger["syntax/broken.py"].note
    assert ledger["syntax/lazy.py"].scanned_by == ("gitleaks",)
    assert ledger["syntax/lazy.py"].skipped_by == ("semgrep", "bandit")
    assert "semgrep did not analyse this file: semgrep-skipped" in ledger["syntax/lazy.py"].note
    assert ledger["syntax/tstring.py"].skipped_by == ("bandit",)
    for path in ("scripts/tool.pyw", "scripts/runner", ".tox/a.py", ".eggs/b.py"):
        assert ledger[path].scanned_by == ("gitleaks", "semgrep", "bandit"), path
        assert ledger[path].skipped_by == (), path


def test_over_cap_file_is_one_crossguard_finding(tmp_path: Path) -> None:
    ctx = _ctx(FINDINGS, tmp_path)
    assert ctx.head_dir is not None
    big = "import pickle\n" + "x = 1\n" * 1000 + "pickle.loads(b'')\n"
    (ctx.head_dir / "app" / "big.py").write_text(big)
    ctx = dataclasses.replace(
        ctx, changed_files=(*ctx.changed_files, ChangedFile("app/big.py", "added"))
    )
    result = _scan(ctx, FINDINGS)
    on_big = [f for f in result.findings if f.file == "app/big.py"]
    assert [(f.kind, f.tool, f.rule_id) for f in on_big] == [
        (FindingKind.FILE_NOT_ANALYSED, "crossguard", "over-size-cap")
    ]
    _assert_coverage(on_big[0])
    entry = next(e for e in result.coverage if e.file == "app/big.py")
    assert set(entry.skipped_by) == {"semgrep", "bandit"}
    assert "over-size-cap" in entry.note
    assert _not_analysed(result) == on_big


def test_severity_follows_the_map_and_the_import_closure(tmp_path: Path) -> None:
    result = _scan(_ctx(FINDINGS, tmp_path), FINDINGS)
    assert _not_analysed(result) == []
    pickle_rules = {("bandit", "B301"), ("semgrep", "crossguard.python.pickle-deserialisation")}
    pickle = {
        (f.file, f.tool): f
        for f in result.findings
        if (f.tool, f.rule_id) in pickle_rules and f.kind is FindingKind.SCANNER_FINDING
    }
    assert set(pickle) == {
        (path, tool)
        for path in ("app/handlers.py", "tests/shared.py", "tests/helper.py")
        for tool in ("bandit", "semgrep")
    }
    ratings = {"bandit": "medium", "semgrep": "warning"}
    for (path, tool), finding in pickle.items():
        assert finding.cwe == "CWE-502"
        assert finding.tool_severity == ratings[tool]
        expected = Severity.MEDIUM if path == "tests/helper.py" else Severity.HIGH
        assert finding.severity is expected, (path, tool)


def test_python_findings_carry_their_enclosing_function(tmp_path: Path) -> None:
    result = _scan(_ctx(FINDINGS, tmp_path), FINDINGS)
    seen: dict[tuple[str, int, str], str | None] = {}
    for finding in result.findings:
        if finding.tool in ("semgrep", "bandit") and finding.lines is not None:
            assert finding.file is not None
            seen[(finding.file, finding.lines.start, finding.tool)] = finding.enclosing_function
    expected = {
        ("app/handlers.py", 12): "load",
        ("app/handlers.py", 16): "run",
        ("app/handlers.py", 20): "evaluate",
        ("app/handlers.py", 24): "parse",
        ("tests/shared.py", 5): "load",
        ("tests/helper.py", 5): "restore",
    }
    for (path, line), name in expected.items():
        assert seen[(path, line, "semgrep")] == name
        assert seen[(path, line, "bandit")] == name
    assert seen[("app/handlers.py", 8, "bandit")] is None
    assert seen[("app/handlers.py", 1, "bandit")] is None


def test_failed_head_run_blocks_once_and_adds_no_per_file_findings(tmp_path: Path) -> None:
    replay = ReplayRunner(COVERAGE)

    def run(call: ToolCall) -> RunResult:
        if call.argv[0] == "bandit":
            return RunResult(exit_code=2)
        return replay(call)

    ctx = _ctx(COVERAGE, tmp_path)
    result = scan(ctx, config=dataclasses.replace(NO_EXTRA_RULES, runner=run))
    bandit = [f for f in result.findings if f.tool == "bandit"]
    assert [(f.kind, f.rule_id, f.file) for f in bandit] == [
        (FindingKind.TOOL_ERROR, "exit-code", None)
    ]
    assert {(f.file, f.tool) for f in _not_analysed(result)} == {("syntax/lazy.py", "semgrep")}
    ledger = {e.file: e for e in result.coverage}
    assert "bandit" in ledger["scripts/runner"].skipped_by
    assert "bandit run failed (exit-code)" in ledger["scripts/runner"].note


def test_a_missing_scanner_run_is_no_evidence(tmp_path: Path) -> None:
    ctx = _ctx(FINDINGS, tmp_path)
    config = dataclasses.replace(NO_EXTRA_RULES, runner=ReplayRunner(FINDINGS))
    runs = [scan_one(ctx, s, config=config) for s in Scanner if s is not Scanner.BANDIT]
    result = assemble_scan(ctx, runs, config=config)
    gaps = {(f.file, f.tool, f.rule_id) for f in _not_analysed(result)}
    assert gaps == {
        (path, "bandit", "bandit-no-evidence")
        for path in ("app/handlers.py", "tests/helper.py", "tests/shared.py")
    }


def test_without_a_manifest_every_python_finding_is_production(tmp_path: Path) -> None:
    result = _scan(_ctx(COVERAGE, tmp_path), COVERAGE)
    b301 = [f for f in result.findings if f.rule_id == "B301"]
    assert b301
    assert {f.severity for f in b301} == {Severity.HIGH}
