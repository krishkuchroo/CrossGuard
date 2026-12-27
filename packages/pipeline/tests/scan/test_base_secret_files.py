"""Which merge-base files hold a secret, as the scan stage tells later stages."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from crossguard_contracts import FindingClass
from crossguard_pipeline import PullRequestRef, ReviewContext
from crossguard_pipeline.scanning.model import (
    FileEvidence,
    RawResult,
    RunStatus,
    Scanner,
    ScannerRun,
    Side,
    Target,
    ToolRun,
)
from crossguard_pipeline.scanning.targets import classify_changed, targets_for
from crossguard_pipeline.stages.scan import assemble_scan
from crossguard_pipeline.types import ChangedFile, ScanResult
from crossguard_testkit.fixtures import load_webhook

PATH = "app/settings.py"


def _ctx(tmp_path: Path) -> ReviewContext:
    for side in ("head", "base"):
        (tmp_path / side / "app").mkdir(parents=True)
        (tmp_path / side / PATH).write_text("a = 1\n", encoding="utf-8")
    return ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=None,
        head_dir=tmp_path / "head",
        merge_base_dir=tmp_path / "base",
        changed_files=(ChangedFile(path=PATH, status="modified"),),
    )


def _side(side: Side, **update: object) -> ToolRun:
    run = ToolRun(
        scanner=Scanner.GITLEAKS,
        side=side,
        status=RunStatus.OK,
        reason="",
        version="8.30.1",
        targets=(PATH,),
    )
    return replace(run, **update)  # pyright: ignore[reportArgumentType]


SECRET = RawResult(
    scanner=Scanner.GITLEAKS,
    rule_id="generic-api-key",
    finding_class=FindingClass.SECRET,
    file=PATH,
    lines=(1, 1),
    column=1,
    cwes=("CWE-798",),
    tool_rating="error",
    fingerprint="0" * 64,
    sarif_ref="x",
)


def _scan(tmp_path: Path, *runs: ScannerRun) -> ScanResult:
    return assemble_scan(_ctx(tmp_path), runs)


def test_a_secret_only_in_the_merge_base_is_no_finding_and_names_its_file(tmp_path: Path) -> None:
    run = ScannerRun(Scanner.GITLEAKS, _side(Side.HEAD), _side(Side.BASE, results=(SECRET, SECRET)))
    result = _scan(tmp_path, run)
    assert not [f for f in result.findings if f.finding_class is FindingClass.SECRET]
    assert result.base_secret_files == (PATH,)


def test_a_clean_merge_base_names_no_file(tmp_path: Path) -> None:
    run = ScannerRun(Scanner.GITLEAKS, _side(Side.HEAD), _side(Side.BASE))
    assert _scan(tmp_path, run).base_secret_files == ()


def test_a_file_the_scanner_did_not_read_counts_as_one_with_a_secret(tmp_path: Path) -> None:
    unread = FileEvidence(PATH, False, "over-size-cap")
    run = ScannerRun(Scanner.GITLEAKS, _side(Side.HEAD), _side(Side.BASE, evidence=(unread,)))
    assert _scan(tmp_path, run).base_secret_files == (PATH,)


def test_a_file_the_scanner_was_not_given_counts_as_one_with_a_secret(tmp_path: Path) -> None:
    for base in (None, _side(Side.BASE, targets=())):
        run = ScannerRun(Scanner.GITLEAKS, _side(Side.HEAD), base)
        assert assemble_scan(_ctx(tmp_path / str(base is None)), (run,)).base_secret_files == (
            PATH,
        )


def test_the_secret_scan_of_the_merge_base_reads_deleted_files(tmp_path: Path) -> None:
    """Their text can go to a model, and no finding of the head is about them."""
    ctx = replace(
        _ctx(tmp_path),
        changed_files=(
            ChangedFile("app/a_gone.py", "removed"),
            ChangedFile(PATH, "removed"),
            ChangedFile(PATH, "modified"),
            ChangedFile("../out.py", "removed"),
        ),
    )
    entries = classify_changed(ctx)
    for scanner in Scanner:
        for side in Side:
            targets = targets_for(scanner, entries, side=side, max_file_bytes=1_000)
            gone = [t for t in targets if t.path == "app/a_gone.py"]
            assert "../out.py" not in [t.path for t in targets]
            wanted = scanner is Scanner.GITLEAKS and side is Side.BASE
            assert gone == ([Target("app/a_gone.py", "app/a_gone.py")] if wanted else [])
            assert [t.path for t in targets].count(PATH) == (0 if scanner is Scanner.OSV else 1)
            if wanted:
                assert targets[-1:] == tuple(gone), "after the files the head is compared with"


@pytest.mark.parametrize(
    "runs",
    [
        (),
        (ScannerRun(Scanner.GITLEAKS, None, None),),
        (ScannerRun(Scanner.GITLEAKS, _side(Side.HEAD), None, base_unavailable="no-merge-base"),),
        (
            ScannerRun(
                Scanner.GITLEAKS,
                _side(Side.HEAD),
                _side(Side.BASE, status=RunStatus.TOOL_ERROR, reason="no-output"),
            ),
        ),
        (
            ScannerRun(
                Scanner.GITLEAKS,
                _side(Side.HEAD),
                _side(Side.BASE, status=RunStatus.TOOL_TIMEOUT, reason="timeout"),
            ),
        ),
        (ScannerRun(Scanner.BANDIT, _side(Side.HEAD), _side(Side.BASE)),),
    ],
    ids=["no-run", "no-head-run", "no-merge-base", "error", "timeout", "another-scanner"],
)
def test_without_a_finished_secret_scan_of_the_merge_base_nothing_is_known(
    tmp_path: Path, runs: tuple[ScannerRun, ...]
) -> None:
    assert _scan(tmp_path, *runs).base_secret_files is None


def test_a_file_whose_path_the_scanner_passes_over_counts_as_one_with_a_secret(
    tmp_path: Path,
) -> None:
    hidden = "node_modules/x.py"
    run = ScannerRun(Scanner.GITLEAKS, _side(Side.HEAD), _side(Side.BASE, targets=(PATH, hidden)))
    assert _scan(tmp_path, run).base_secret_files == (hidden,)
