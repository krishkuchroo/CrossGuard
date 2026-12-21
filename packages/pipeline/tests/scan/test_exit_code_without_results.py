"""An exit code that says results exist, with no result parsed, is a tool error."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest

from crossguard_contracts import FindingKind
from crossguard_pipeline.scanning import (
    EXIT_CODE_WITHOUT_RESULTS,
    ReplayRunner,
    RunResult,
    ScanConfig,
    ToolCall,
    bandit,
    case_context,
    gitleaks,
    materialize_case,
    osv,
)
from crossguard_pipeline.stages import scan
from crossguard_pipeline.types import ReviewContext, ScanResult

RECORDINGS = Path(__file__).resolve().parent.parent / "fixtures" / "recordings"
NO_EXTRA_RULES = ScanConfig(semgrep_rule_dirs=())

Runner = Callable[[ToolCall], RunResult]


def _ctx(case_dir: Path, tmp_path: Path) -> ReviewContext:
    case = materialize_case(case_dir, tmp_path / "case")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(exist_ok=True)
    return case_context(case, artifact_dir=artifacts)


def _drop_results(path: Path) -> None:
    """Rewrite a recorded SARIF or OSV JSON output with every result removed."""
    data = cast("dict[str, Any]", json.loads(path.read_text(encoding="utf-8")))
    for run in data.get("runs", []):
        run["results"] = []
    if "results" in data:
        data["results"] = []
    path.write_text(json.dumps(data), encoding="utf-8")


def _emptied(case_dir: Path, tool: str, exit_code: int) -> Runner:
    """Replay ``case_dir``; for ``tool``'s head scan calls, drop every result
    and answer with ``exit_code``."""
    replay = ReplayRunner(case_dir)

    def run(call: ToolCall) -> RunResult:
        result = replay(call)
        head_side = "-head-" in call.cwd.parent.name
        if call.argv[0] != tool or not call.outputs or not head_side:
            return result
        for path in call.outputs.values():
            if path.exists():
                _drop_results(path)
        return dataclasses.replace(result, exit_code=exit_code)

    return run


def _tool_errors(result: ScanResult, tool: str) -> list[tuple[FindingKind, str]]:
    return [
        (f.kind, f.rule_id)
        for f in result.findings
        if f.tool == tool and f.kind is FindingKind.TOOL_ERROR
    ]


@pytest.mark.parametrize(
    ("case", "argv0", "tool", "exit_code"),
    [
        ("gitleaks_secrets", "gitleaks", "gitleaks", gitleaks.RESULTS_EXIT_CODE),
        ("python_findings", "bandit", "bandit", bandit.RESULTS_EXIT_CODE),
        ("osv_bump", "osv-scanner", "osv-scanner", osv.RESULTS_EXIT_CODE),
    ],
    ids=["gitleaks", "bandit", "osv-scanner"],
)
def test_results_exit_code_with_no_results_is_a_tool_error(
    tmp_path: Path, case: str, argv0: str, tool: str, exit_code: int
) -> None:
    runner = _emptied(RECORDINGS / case, argv0, exit_code)
    result = scan(
        _ctx(RECORDINGS / case, tmp_path), config=dataclasses.replace(NO_EXTRA_RULES, runner=runner)
    )
    assert _tool_errors(result, tool) == [(FindingKind.TOOL_ERROR, EXIT_CODE_WITHOUT_RESULTS)]
    assert not [
        f for f in result.findings if f.tool == tool and f.kind is FindingKind.SCANNER_FINDING
    ]


def test_gitleaks_exit_zero_with_no_results_is_clean(tmp_path: Path) -> None:
    case = RECORDINGS / "gitleaks_secrets"
    runner = _emptied(case, "gitleaks", 0)
    result = scan(_ctx(case, tmp_path), config=dataclasses.replace(NO_EXTRA_RULES, runner=runner))
    assert _tool_errors(result, "gitleaks") == []
    assert not [f for f in result.findings if f.kind is FindingKind.SCANNER_FINDING]


def test_the_constants() -> None:
    assert EXIT_CODE_WITHOUT_RESULTS == "exit-code-without-results"
    assert (gitleaks.RESULTS_EXIT_CODE, bandit.RESULTS_EXIT_CODE, osv.RESULTS_EXIT_CODE) == (
        2,
        1,
        1,
    )
    for module in (gitleaks, bandit, osv):
        assert module.RESULTS_EXIT_CODE in module.SUCCESS_EXIT_CODES
