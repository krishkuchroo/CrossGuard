"""The coverage ledger accounts for every changed file, and every hiding shape
of a changed path is a blocking finding (spec 5.2 step 2)."""

from __future__ import annotations

import dataclasses
import os
from collections.abc import Sequence
from pathlib import Path

import pytest

from crossguard_contracts import (
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    Manifest,
    Novelty,
    SurfaceClass,
    SurfaceRule,
)
from crossguard_pipeline.scanning import (
    ReplayRunner,
    RunResult,
    ScanConfig,
    ToolCall,
    case_context,
    classify_changed,
    materialize_case,
)
from crossguard_pipeline.scanning.ledger import (
    INVALID_PATH_NOTE,
    NO_HEAD_CHECKOUT_NOTE,
    NOT_PYTHON_NOTE,
    REMOVED_NOTE,
)
from crossguard_pipeline.stages import scan
from crossguard_pipeline.types import ChangedFile, PullRequestRef, ReviewContext, ScanResult

CASE = Path(__file__).resolve().parent.parent / "fixtures" / "recordings" / "gitleaks_secrets"

ZEROS = "0" * 40
PR = PullRequestRef(
    repo="example/ledger",
    repo_id=1,
    pr_number=1,
    head_sha=ZEROS,
    base_sha=ZEROS,
    base_ref="main",
    head_repo_id=1,
    author_id=1,
    installation_id=1,
)


class CountingRunner:
    """Answers every call as a missing binary and remembers the calls."""

    def __init__(self) -> None:
        self.calls: list[ToolCall] = []

    def __call__(self, call: ToolCall) -> RunResult:
        self.calls.append(call)
        return RunResult(exit_code=None, not_found=True)


def _write(root: Path, files: dict[str, bytes]) -> None:
    for rel, data in files.items():
        dest = root.joinpath(*rel.split("/"))
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)


def _ctx(
    tmp_path: Path,
    changed: Sequence[ChangedFile],
    *,
    head: bool = True,
    manifest: Manifest | None = None,
) -> ReviewContext:
    head_dir = tmp_path / "head"
    head_dir.mkdir(exist_ok=True)
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(exist_ok=True)
    return ReviewContext(
        pr=PR,
        manifest=manifest,
        head_dir=head_dir if head else None,
        changed_files=tuple(changed),
        artifact_dir=artifacts,
    )


def _stage_findings(result: ScanResult) -> list[Finding]:
    return [f for f in result.findings if f.tool == "crossguard"]


def _assert_policy(finding: Finding, kind: FindingKind) -> None:
    assert finding.kind is kind
    assert finding.source is FindingSource.COVERAGE
    assert finding.finding_class is FindingClass.POLICY
    assert finding.novelty is Novelty.NEW
    assert finding.tool == "crossguard"


def _one_entry_per_changed_file(ctx: ReviewContext, result: ScanResult) -> None:
    assert [e.file for e in result.coverage] == [c.path for c in ctx.changed_files]


def test_hiding_shapes_are_unscannable_content(tmp_path: Path) -> None:
    head = tmp_path / "head"
    _write(head, {"target.txt": b"x\n", "nb.ipynb": b"{}\n", "real/f.py": b"x = 1\n"})
    os.symlink(head / "target.txt", head / "link.py")
    os.symlink(head / "real", head / "linkdir", target_is_directory=True)
    (head / "vendor" / "lib").mkdir(parents=True)
    os.mkfifo(head / "pipe")
    changed = [
        ChangedFile("link.py", "added"),
        ChangedFile("linkdir/f.py", "added"),
        ChangedFile("vendor/lib", "added"),
        ChangedFile("pipe", "added"),
        ChangedFile("nb.ipynb", "modified"),
    ]
    ctx = _ctx(tmp_path, changed)
    result = scan(ctx, config=ScanConfig(runner=CountingRunner()))
    found = _stage_findings(result)
    assert sorted((f.rule_id, f.file) for f in found) == [
        ("not-regular-file", "pipe"),
        ("notebook", "nb.ipynb"),
        ("submodule-or-directory", "vendor/lib"),
        ("symlink", "link.py"),
        ("symlink", "linkdir/f.py"),
    ]
    for finding in found:
        _assert_policy(finding, FindingKind.UNSCANNABLE_CONTENT)
    _one_entry_per_changed_file(ctx, result)
    ledger = {e.file: e for e in result.coverage}
    assert ledger["link.py"].note == "symlink at the head; not scanned"
    assert ledger["vendor/lib"].note == "directory or submodule at the head; not scanned"
    assert ledger["pipe"].note == "non-regular file at the head; not scanned"
    assert "notebook" in ledger["nb.ipynb"].note


@pytest.mark.parametrize(
    "change",
    [
        ChangedFile("../escape.py", "added"),
        ChangedFile("/abs.py", "added"),
        ChangedFile("a\\b.py", "added"),
        ChangedFile("a\x00b.py", "added"),
        ChangedFile("a//b.py", "added"),
        ChangedFile("a/./b.py", "modified"),
        ChangedFile("", "added"),
        ChangedFile("ok.py", "renamed", previous_path="../outside.py"),
    ],
    ids=["dotdot", "absolute", "backslash", "nul", "empty-segment", "dot", "empty", "rename-from"],
)
def test_invalid_path_is_unscannable_and_read_nowhere(tmp_path: Path, change: ChangedFile) -> None:
    _write(tmp_path, {"escape.py": b"x = 1\n", "outside.py": b"x = 1\n"})
    _write(tmp_path / "head", {"ok.py": b"x = 1\n"})
    runner = CountingRunner()
    ctx = _ctx(tmp_path, [change])
    result = scan(ctx, config=ScanConfig(runner=runner))
    assert runner.calls == []
    (finding,) = result.findings
    _assert_policy(finding, FindingKind.UNSCANNABLE_CONTENT)
    assert finding.rule_id == "invalid-path"
    assert finding.file is None
    (entry,) = result.coverage
    assert entry.note == INVALID_PATH_NOTE
    assert entry.scanned_by == ()


def test_changed_file_absent_at_head_is_a_tool_error(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, [ChangedFile("gone.py", "added")])
    result = scan(ctx, config=ScanConfig(runner=CountingRunner()))
    (finding,) = result.findings
    _assert_policy(finding, FindingKind.TOOL_ERROR)
    assert (finding.rule_id, finding.file) == ("missing-at-head", "gone.py")
    _one_entry_per_changed_file(ctx, result)


def test_no_head_checkout_is_one_tool_error(tmp_path: Path) -> None:
    changed = [
        ChangedFile("a.py", "added"),
        ChangedFile("b.txt", "modified"),
        ChangedFile("old.py", "removed"),
    ]
    runner = CountingRunner()
    ctx = _ctx(tmp_path, changed, head=False)
    result = scan(ctx, config=ScanConfig(runner=runner))
    assert runner.calls == []
    (finding,) = result.findings
    _assert_policy(finding, FindingKind.TOOL_ERROR)
    assert (finding.rule_id, finding.file) == ("no-head-checkout", None)
    _one_entry_per_changed_file(ctx, result)
    notes = [e.note for e in result.coverage]
    assert notes == [NO_HEAD_CHECKOUT_NOTE, NO_HEAD_CHECKOUT_NOTE, REMOVED_NOTE]
    assert all(e.scanned_by == () for e in result.coverage)


def test_no_changed_files_is_a_clean_result(tmp_path: Path) -> None:
    runner = CountingRunner()
    assert scan(_ctx(tmp_path, []), config=ScanConfig(runner=runner)) == ScanResult()
    assert scan(_ctx(tmp_path, [], head=False), config=ScanConfig(runner=runner)) == ScanResult()
    assert runner.calls == []


def test_removed_file_has_an_entry_and_no_finding(tmp_path: Path) -> None:
    _write(tmp_path / "head", {"kept.txt": b"x\n"})
    changed = [ChangedFile("gone/old.py", "removed"), ChangedFile("kept.txt", "modified")]
    ctx = _ctx(tmp_path, changed)
    result = scan(ctx, config=ScanConfig(runner=CountingRunner()))
    _one_entry_per_changed_file(ctx, result)
    entry = result.coverage[0]
    assert (entry.file, entry.scanned_by, entry.note) == ("gone/old.py", (), REMOVED_NOTE)
    assert not [f for f in result.findings if f.file == "gone/old.py"]
    assert _stage_findings(result) == []


def test_classify_changed_sets_python_and_notebook(tmp_path: Path) -> None:
    _write(
        tmp_path / "head",
        {
            "app/main.py": b"x = 1\n",
            "bin/run": b"#!/usr/bin/env python3\nprint(1)\n",
            "bin/sh-run": b"#!/bin/sh\necho 1\n",
            "nb.IPYNB": b"{}\n",
            "README.md": b"# x\n",
        },
    )
    changed = [
        ChangedFile("app/main.py", "added"),
        ChangedFile("bin/run", "added"),
        ChangedFile("bin/sh-run", "added"),
        ChangedFile("nb.IPYNB", "added"),
        ChangedFile("README.md", "modified"),
        ChangedFile("gone.py", "removed"),
        ChangedFile("README.md", "modified", previous_path="a/../b"),
    ]
    entries = classify_changed(_ctx(tmp_path, changed))
    assert [(e.valid, e.is_python, e.is_notebook) for e in entries] == [
        (True, True, False),
        (True, True, False),
        (True, False, False),
        (True, False, True),
        (True, False, False),
        (True, False, False),
        (False, False, False),
    ]
    assert entries[5].head_kind is None
    assert entries[6].head_kind is None


def test_non_python_production_files_are_listed(tmp_path: Path) -> None:
    _write(
        tmp_path / "head",
        {"src/settings.cfg": b"a = 1\n", "docs/guide.md": b"# g\n", "app/main.py": b"x = 1\n"},
    )
    changed = [
        ChangedFile("src/settings.cfg", "added"),
        ChangedFile("docs/guide.md", "added"),
        ChangedFile("app/main.py", "added"),
    ]
    manifest = Manifest(surfaces=[SurfaceRule(pattern="docs/**", surface=SurfaceClass.DOCS)])
    with_manifest = scan(
        _ctx(tmp_path, changed, manifest=manifest), config=ScanConfig(runner=CountingRunner())
    )
    assert with_manifest.files_not_analysed == ("src/settings.cfg",)
    ledger = {e.file: e for e in with_manifest.coverage}
    assert NOT_PYTHON_NOTE in ledger["src/settings.cfg"].note
    assert NOT_PYTHON_NOTE not in ledger["docs/guide.md"].note
    assert NOT_PYTHON_NOTE not in ledger["app/main.py"].note
    without = scan(_ctx(tmp_path, changed), config=ScanConfig(runner=CountingRunner()))
    assert without.files_not_analysed == ("src/settings.cfg", "docs/guide.md")


def _case_ctx(tmp_path: Path) -> ReviewContext:
    case = materialize_case(CASE, tmp_path / "case")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    return case_context(case, artifact_dir=artifacts)


def test_merge_base_failure_marks_head_findings_new_and_says_why(tmp_path: Path) -> None:
    replay = ReplayRunner(CASE)

    def run(call: ToolCall) -> RunResult:
        if any("base-gitleaks" in arg for arg in call.argv):
            return RunResult(exit_code=1)
        return replay(call)

    result = scan(_case_ctx(tmp_path), config=ScanConfig(runner=run))
    assert replay.mismatches == []
    scanner = [f for f in result.findings if f.kind is FindingKind.SCANNER_FINDING]
    assert scanner
    assert {f.novelty for f in scanner} == {Novelty.NEW}
    others = [f for f in result.findings if f.kind is not FindingKind.SCANNER_FINDING]
    assert [(f.kind, f.rule_id) for f in others] == [
        (FindingKind.SUPPRESSION_ADDED, "inline-gitleaks-allow")
    ]
    ledger = {e.file: e for e in result.coverage}
    note = ledger["config/app.cfg"].note
    assert "gitleaks merge-base scan unavailable (exit-code)" in note
    assert "head findings are marked new" in note
    assert "gitleaks" in ledger["config/app.cfg"].scanned_by


def test_no_merge_base_checkout_is_noted(tmp_path: Path) -> None:
    replay = ReplayRunner(CASE)
    ctx = dataclasses.replace(_case_ctx(tmp_path), merge_base_dir=None)
    result = scan(ctx, config=ScanConfig(runner=replay))
    assert replay.mismatches == []
    scanner = [f for f in result.findings if f.kind is FindingKind.SCANNER_FINDING]
    assert {f.novelty for f in scanner} == {Novelty.NEW}
    for entry in result.coverage:
        assert "merge-base scan unavailable (no-merge-base-checkout)" in entry.note
