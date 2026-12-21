"""Suppressions the pull request adds are blocking suppression_added findings (V15)."""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from pathlib import Path

from crossguard_contracts import FindingClass, FindingKind, FindingSource, Novelty
from crossguard_pipeline.scanning import (
    ReplayRunner,
    RunResult,
    ScanConfig,
    ToolCall,
    case_context,
    materialize_case,
)
from crossguard_pipeline.stages import scan
from crossguard_pipeline.types import ChangedFile, PullRequestRef, ReviewContext, ScanResult

RECORDINGS = Path(__file__).resolve().parent.parent / "fixtures" / "recordings"
FINDINGS = RECORDINGS / "python_findings"
NO_EXTRA_RULES = ScanConfig(semgrep_rule_dirs=())
PR = PullRequestRef(
    repo="example/suppressions",
    repo_id=1,
    pr_number=1,
    head_sha="0" * 40,
    base_sha="0" * 40,
    base_ref="main",
    head_repo_id=1,
    author_id=1,
    installation_id=1,
)


def _not_found(call: ToolCall) -> RunResult:
    del call
    return RunResult(exit_code=None, not_found=True)


NOT_FOUND = dataclasses.replace(NO_EXTRA_RULES, runner=_not_found)


def _write(root: Path, files: Mapping[str, bytes]) -> None:
    for rel, data in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def _scan_trees(
    tmp_path: Path,
    head: Mapping[str, bytes],
    base: Mapping[str, bytes],
    changed: list[ChangedFile],
) -> ScanResult:
    head_dir, base_dir = tmp_path / "head", tmp_path / "base"
    head_dir.mkdir()
    base_dir.mkdir()
    _write(head_dir, head)
    _write(base_dir, base)
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    ctx = ReviewContext(
        pr=PR,
        manifest=None,
        head_dir=head_dir,
        merge_base_dir=base_dir,
        changed_files=tuple(changed),
        artifact_dir=artifacts,
    )
    return scan(ctx, config=NOT_FOUND)


def _added(result: ScanResult) -> list[tuple[str, str | None, int | None]]:
    return sorted(
        (f.rule_id, f.file, None if f.lines is None else f.lines.start)
        for f in result.findings
        if f.kind is FindingKind.SUPPRESSION_ADDED
    )


def test_replayed_inline_markers_are_findings_and_not_honoured(tmp_path: Path) -> None:
    case = materialize_case(FINDINGS, tmp_path / "case")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    replay = ReplayRunner(FINDINGS)
    result = scan(
        case_context(case, artifact_dir=artifacts),
        config=dataclasses.replace(NO_EXTRA_RULES, runner=replay),
    )
    assert replay.mismatches == []
    added = [f for f in result.findings if f.kind is FindingKind.SUPPRESSION_ADDED]
    assert sorted((f.rule_id, f.file) for f in added) == [
        ("inline-nosec", "app/handlers.py"),
        ("inline-nosemgrep", "app/handlers.py"),
    ]
    head_lines = (case.head / "app" / "handlers.py").read_bytes().splitlines()
    for finding in added:
        assert finding.tool == "crossguard"
        assert finding.source is FindingSource.COVERAGE
        assert finding.finding_class is FindingClass.POLICY
        assert finding.novelty is Novelty.NEW
        assert finding.lines is not None
        marker = b"nosec" if finding.rule_id == "inline-nosec" else b"nosemgrep"
        assert marker in head_lines[finding.lines.start - 1]
    lines = {f.rule_id: f.lines.start for f in added if f.lines is not None}
    scanner = {
        (f.tool, f.rule_id, f.lines.start)
        for f in result.findings
        if f.kind is FindingKind.SCANNER_FINDING and f.lines is not None
    }
    assert ("bandit", "B602", lines["inline-nosec"]) in scanner
    assert any(
        tool == "semgrep" and "eval" in rule and line == lines["inline-nosemgrep"]
        for tool, rule, line in scanner
    )


def test_equal_marker_count_gives_no_finding(tmp_path: Path) -> None:
    base = {"app/x.py": b"a = 1  # nosec\nb = 2\n"}
    head = {"app/x.py": b"b = 2\na = 1  # nosec\n"}
    result = _scan_trees(tmp_path, head, base, [ChangedFile("app/x.py", "modified")])
    assert _added(result) == []


def test_rename_compares_against_the_previous_path(tmp_path: Path) -> None:
    base = {"old/x.py": b"a = 1  # nosec\n", "old/y.py": b"b = 2\n"}
    head = {"new/x.py": b"a = 1  # nosec\n", "new/y.py": b"b = 2  # NOSEC\n"}
    changed = [
        ChangedFile("new/x.py", "renamed", previous_path="old/x.py"),
        ChangedFile("new/y.py", "renamed", previous_path="old/y.py"),
    ]
    result = _scan_trees(tmp_path, head, base, changed)
    assert _added(result) == [("inline-nosec", "new/y.py", 1)]


def test_added_file_with_gitleaks_allow(tmp_path: Path) -> None:
    head = {"notes/a.md": b"intro\ntoken here # gitleaks:allow\n"}
    result = _scan_trees(tmp_path, head, {}, [ChangedFile("notes/a.md", "added")])
    assert _added(result) == [("inline-gitleaks-allow", "notes/a.md", 2)]


def test_added_ignore_entries_are_findings(tmp_path: Path) -> None:
    base = {
        ".gitleaksignore": b"# known\nabc:config/app.cfg:generic-api-key:3\n",
        "osv-scanner.toml": b'[[IgnoredVulns]]\nid = "CVE-2020-1"\n',
    }
    head = {
        ".semgrepignore": b"tests/\n",
        ".gitleaksignore": b"# known\nabc:config/app.cfg:generic-api-key:3\ndef:x.py:rule:1\n",
        "osv-scanner.toml": b'[[IgnoredVulns]]\nid = "CVE-2020-1"\nreason = "later"\n',
        ".semgrep/rules.yml": b"rules: []\n",
    }
    changed = [
        ChangedFile(".semgrepignore", "added"),
        ChangedFile(".gitleaksignore", "modified"),
        ChangedFile("osv-scanner.toml", "modified"),
        ChangedFile(".semgrep/rules.yml", "added"),
    ]
    result = _scan_trees(tmp_path, head, base, changed)
    assert _added(result) == [
        ("ignore-entry-added", ".gitleaksignore", 3),
        ("ignore-entry-added", ".semgrep/rules.yml", 1),
        ("ignore-entry-added", ".semgrepignore", 1),
        ("ignore-entry-added", "osv-scanner.toml", 3),
    ]


def test_blank_and_comment_lines_and_removed_files_give_none(tmp_path: Path) -> None:
    base = {".gitleaksignore": b"abc:f:r:1\n", ".bandit": b"[bandit]\nskips = B101\n"}
    head = {".gitleaksignore": b"\n# a note\nabc:f:r:1\n\n   \n"}
    changed = [
        ChangedFile(".gitleaksignore", "modified"),
        ChangedFile(".bandit", "removed"),
    ]
    result = _scan_trees(tmp_path, head, base, changed)
    assert _added(result) == []
