"""Every Gitleaks failure shape becomes one finding; the pin is checked."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from crossguard_contracts import Finding, FindingClass, FindingKind, FindingSource, Novelty
from crossguard_pipeline.scanning import (
    ReplayRunner,
    RunResult,
    RunStatus,
    ScanConfig,
    Scanner,
    ToolCall,
    case_context,
    materialize_case,
)
from crossguard_pipeline.stages import scan, scan_one
from crossguard_pipeline.types import ReviewContext, ScanResult

CASE = Path(__file__).resolve().parent.parent / "fixtures" / "recordings" / "gitleaks_secrets"

Runner = Callable[[ToolCall], RunResult]


def _ctx(tmp_path: Path) -> ReviewContext:
    case = materialize_case(CASE, tmp_path / "case")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    return case_context(case, artifact_dir=artifacts)


def _is_version(call: ToolCall) -> bool:
    return call.argv[1:] == ("version",)


def _version_ok(scan_result: Runner) -> Runner:
    """A runner that answers ``gitleaks version`` with the pin and ``scan_result`` otherwise."""

    def run(call: ToolCall) -> RunResult:
        if _is_version(call):
            return RunResult(exit_code=0, stdout=b"8.30.1\n")
        return scan_result(call)

    return run


def _coverage_findings(result: ScanResult) -> list[Finding]:
    """Coverage findings other than the case's own added ``gitleaks:allow``
    line, which is a suppression_added finding whatever the tool did."""
    return [
        f
        for f in result.findings
        if f.kind not in (FindingKind.SCANNER_FINDING, FindingKind.SUPPRESSION_ADDED)
    ]


def _only_failure(result: ScanResult, kind: FindingKind, rule_id: str) -> None:
    findings = _coverage_findings(result)
    assert [(f.kind, f.rule_id, f.tool) for f in findings] == [(kind, rule_id, "gitleaks")]
    (finding,) = findings
    assert finding.source is FindingSource.COVERAGE
    assert finding.finding_class is FindingClass.POLICY
    assert finding.novelty is Novelty.NEW
    assert finding.tool_severity == "error"
    assert not [f for f in result.findings if f.kind is FindingKind.SCANNER_FINDING]


def _write_sarif(data: bytes, code: int = 2) -> Runner:
    def run(call: ToolCall) -> RunResult:
        call.outputs["sarif"].write_bytes(data)
        return RunResult(exit_code=code)

    return run


def _returns(result: RunResult) -> Runner:
    def run(call: ToolCall) -> RunResult:
        del call
        return result

    return run


@pytest.mark.parametrize(
    ("runner", "kind", "rule_id"),
    [
        (
            _returns(RunResult(exit_code=None, not_found=True)),
            FindingKind.TOOL_ERROR,
            "binary-not-found",
        ),
        (
            _version_ok(_returns(RunResult(exit_code=None, timed_out=True))),
            FindingKind.TOOL_TIMEOUT,
            "timeout",
        ),
        (_version_ok(_returns(RunResult(exit_code=1))), FindingKind.TOOL_ERROR, "exit-code"),
        (_version_ok(_returns(RunResult(exit_code=2))), FindingKind.TOOL_ERROR, "no-output"),
        (
            _version_ok(_write_sarif(b"not json at all")),
            FindingKind.TOOL_ERROR,
            "unparsable-output",
        ),
        (_version_ok(_write_sarif(b'{"runs": []}')), FindingKind.TOOL_ERROR, "unparsable-output"),
    ],
    ids=["not-found", "timeout", "exit-1", "no-output", "not-json", "no-runs"],
)
def test_failure_becomes_one_finding(
    tmp_path: Path, runner: Runner, kind: FindingKind, rule_id: str
) -> None:
    result = scan(_ctx(tmp_path), config=ScanConfig(runner=runner))
    _only_failure(result, kind, rule_id)
    for entry in result.coverage:
        assert entry.scanned_by == ()
        assert "gitleaks" in entry.skipped_by


def test_report_with_no_rules_is_a_tool_error(tmp_path: Path) -> None:
    replay = ReplayRunner(CASE)

    def run(call: ToolCall) -> RunResult:
        result = replay(call)
        sarif = call.outputs.get("sarif")
        if sarif is not None and sarif.exists():
            data = json.loads(sarif.read_text(encoding="utf-8"))
            data["runs"][0]["tool"]["driver"]["rules"] = []
            sarif.write_text(json.dumps(data), encoding="utf-8")
        return result

    result = scan(_ctx(tmp_path), config=ScanConfig(runner=run))
    assert replay.mismatches == []
    _only_failure(result, FindingKind.TOOL_ERROR, "no-rules-loaded")


def test_a_runner_that_raises_is_an_internal_error(tmp_path: Path) -> None:
    def run(call: ToolCall) -> RunResult:
        raise RuntimeError("boom")

    ctx = _ctx(tmp_path)
    run_one = scan_one(ctx, Scanner.GITLEAKS, config=ScanConfig(runner=run))
    assert run_one.head is not None
    assert run_one.head.status is RunStatus.TOOL_ERROR
    assert run_one.head.reason == "internal-error"
    _only_failure(
        scan(ctx, config=ScanConfig(runner=run)), FindingKind.TOOL_ERROR, "internal-error"
    )


def test_base_side_failure_makes_every_head_finding_new(tmp_path: Path) -> None:
    replay = ReplayRunner(CASE)

    def run(call: ToolCall) -> RunResult:
        if any(arg.endswith("base-gitleaks.sarif.json") for arg in call.argv):
            return RunResult(exit_code=1)
        return replay(call)

    result = scan(_ctx(tmp_path), config=ScanConfig(runner=run))
    assert _coverage_findings(result) == []
    scanner = [f for f in result.findings if f.kind is FindingKind.SCANNER_FINDING]
    assert len(scanner) == 6
    assert {f.novelty for f in scanner} == {Novelty.NEW}


def _with_version(stdout: bytes) -> Runner:
    replay = ReplayRunner(CASE)

    def run(call: ToolCall) -> RunResult:
        if _is_version(call):
            return RunResult(exit_code=0, stdout=stdout)
        return replay(call)

    return run


def test_version_other_than_the_pin_is_a_tool_error(tmp_path: Path) -> None:
    result = scan(_ctx(tmp_path), config=ScanConfig(runner=_with_version(b"8.30.0\n")))
    errors = _coverage_findings(result)
    assert [(f.kind, f.rule_id, f.tool) for f in errors] == [
        (FindingKind.TOOL_ERROR, "version-mismatch", "gitleaks")
    ]
    assert len([f for f in result.findings if f.kind is FindingKind.SCANNER_FINDING]) == 6


def test_pin_check_can_be_turned_off(tmp_path: Path) -> None:
    config = ScanConfig(runner=_with_version(b"8.30.0\n"), enforce_pins=False)
    result = scan(_ctx(tmp_path), config=config)
    assert _coverage_findings(result) == []


def test_unusable_version_output_is_a_mismatch(tmp_path: Path) -> None:
    result = scan(_ctx(tmp_path), config=ScanConfig(runner=_with_version(b"hello world\n")))
    assert [f.rule_id for f in _coverage_findings(result)] == ["version-mismatch"]


def test_recorded_version_matches_the_pin(tmp_path: Path) -> None:
    result = scan(_ctx(tmp_path), config=ScanConfig(runner=ReplayRunner(CASE)))
    assert _coverage_findings(result) == []
