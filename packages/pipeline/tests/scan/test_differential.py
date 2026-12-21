"""New versus pre-existing (D-36): extra occurrences on changed lines first
(V21), touched enclosing scopes, moved but untouched code."""

from __future__ import annotations

import dataclasses
from pathlib import Path

from crossguard_contracts import FindingClass, FindingKind, Novelty
from crossguard_pipeline.scanning import (
    RawResult,
    ReplayRunner,
    ScanConfig,
    Scanner,
    case_context,
    mark_novelty,
    materialize_case,
)
from crossguard_pipeline.stages import scan
from crossguard_pipeline.types import ReviewContext, ScanResult

RECORDINGS = Path(__file__).resolve().parent.parent / "fixtures" / "recordings"
CASE = RECORDINGS / "python_differential"
NO_EXTRA_RULES = ScanConfig(semgrep_rule_dirs=())
PICKLE_RULES = {("bandit", "B301"), ("semgrep", "crossguard.python.pickle-deserialisation")}


def _ctx(tmp_path: Path) -> ReviewContext:
    case = materialize_case(CASE, tmp_path / "case")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    return case_context(case, artifact_dir=artifacts)


def _scan(ctx: ReviewContext) -> ScanResult:
    replay = ReplayRunner(CASE)
    result = scan(ctx, config=dataclasses.replace(NO_EXTRA_RULES, runner=replay))
    assert replay.mismatches == []
    return result


def _novelty(result: ScanResult) -> dict[tuple[str, str, str | None], Novelty]:
    out: dict[tuple[str, str, str | None], Novelty] = {}
    for f in result.findings:
        if f.kind is FindingKind.SCANNER_FINDING:
            out[(f.tool, f.rule_id, f.enclosing_function)] = f.novelty
    return out


def test_replayed_differential(tmp_path: Path) -> None:
    marks = _novelty(_scan(_ctx(tmp_path)))
    for tool, rule in PICKLE_RULES:
        assert marks[(tool, rule, "load_c")] is Novelty.NEW
        assert marks[(tool, rule, "load_b")] is Novelty.NEW
        assert marks[(tool, rule, "load_a")] is Novelty.PRE_EXISTING
    assert marks[("bandit", "B403", None)] is Novelty.NEW


def test_findings_hold_both_novelties(tmp_path: Path) -> None:
    result = _scan(_ctx(tmp_path))
    scanner = [f for f in result.findings if f.kind is FindingKind.SCANNER_FINDING]
    assert {f.novelty for f in scanner} == {Novelty.NEW, Novelty.PRE_EXISTING}
    assert len(scanner) == 7


def test_no_merge_base_makes_every_finding_new(tmp_path: Path) -> None:
    ctx = dataclasses.replace(_ctx(tmp_path), merge_base_dir=None)
    replay = ReplayRunner(CASE)
    result = scan(ctx, config=dataclasses.replace(NO_EXTRA_RULES, runner=replay))
    scanner = [f for f in result.findings if f.kind is FindingKind.SCANNER_FINDING]
    assert scanner
    assert {f.novelty for f in scanner} == {Novelty.NEW}


def _raw(line: int, fp: str = "f" * 64) -> RawResult:
    return RawResult(
        scanner=Scanner.BANDIT,
        rule_id="B301",
        finding_class=FindingClass.SAST,
        file="app/x.py",
        lines=(line, line),
        column=1,
        cwes=("CWE-502",),
        tool_rating="medium",
        fingerprint=fp,
        sarif_ref=None,
    )


def test_extra_occurrences_prefer_changed_lines_then_highest_line() -> None:
    head = [_raw(3), _raw(10), _raw(20), _raw(30)]
    base = [_raw(3), _raw(10)]
    changed = {3}
    marks = mark_novelty(
        head,
        base,
        on_changed_line=lambda r: r.lines is not None and r.lines[0] in changed,
    )
    assert marks == [Novelty.NEW, Novelty.PRE_EXISTING, Novelty.PRE_EXISTING, Novelty.NEW]


def test_scope_touch_makes_a_counted_result_new() -> None:
    head = [_raw(3), _raw(10, fp="e" * 64)]
    base = [_raw(3), _raw(10, fp="e" * 64)]
    marks = mark_novelty(
        head, base, scope_touched=lambda r: r.lines is not None and r.lines[0] == 10
    )
    assert marks == [Novelty.PRE_EXISTING, Novelty.NEW]
