"""Which merge-base files hold a secret, as the scan stage tells later stages."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from crossguard_contracts import FindingClass, FindingKind, Novelty
from crossguard_pipeline import PullRequestRef, ReviewContext
from crossguard_pipeline.scanning.model import (
    TOOL_PINS,
    FileEvidence,
    RawResult,
    RunStatus,
    ScanConfig,
    Scanner,
    ScannerRun,
    Side,
    Target,
    ToolRun,
)
from crossguard_pipeline.scanning.runner import RunResult, ToolCall
from crossguard_pipeline.scanning.targets import classify_changed, deleted_targets
from crossguard_pipeline.stages.scan import assemble_scan, scan_one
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


GONE = "app/gone.py"


class _Gitleaks:
    """Finds the word SECRET, as the pinned version would write it. A
    call over a tree that holds the word FAIL runs out of time."""

    def __init__(self) -> None:
        self.trees: list[list[str]] = []

    def __call__(self, call: ToolCall) -> RunResult:
        if call.argv[1:] == ("version",):
            return RunResult(exit_code=0, stdout=TOOL_PINS["gitleaks"].encode("ascii") + b"\n")
        tree = call.cwd / "tree"
        texts = {
            path.relative_to(tree).as_posix(): path.read_text(encoding="utf-8")
            for path in sorted(tree.rglob("*"))
            if path.is_file()
        }
        self.trees.append(list(texts))
        if any("FAIL" in text for text in texts.values()):
            return RunResult(exit_code=None, timed_out=True)
        region = {"startLine": 1, "endLine": 1, "startColumn": 1, "endColumn": 7}
        results = [
            {
                "ruleId": "r1",
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"tree/{path}"},
                            "region": region,
                        }
                    }
                ],
            }
            for path, text in texts.items()
            if "SECRET" in text
        ]
        driver = {"name": "gitleaks", "version": TOOL_PINS["gitleaks"], "rules": [{"id": "r1"}]}
        sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": driver}, "results": results}]}
        call.outputs["sarif"].write_text(json.dumps(sarif), encoding="utf-8")
        return RunResult(exit_code=2 if results else 0)


def _with_deleted(tmp_path: Path, text: str) -> tuple[ScanResult, _Gitleaks]:
    """An old secret stays in ``PATH``, another line of it changes, and a file is deleted."""
    ctx = _ctx(tmp_path)
    old = "SECRET = 1\n\n\ndef f():\n    return 1\n"
    (tmp_path / "base" / PATH).write_text(old, encoding="utf-8")
    (tmp_path / "head" / PATH).write_text(old.replace("return 1", "return 2"), encoding="utf-8")
    (tmp_path / "base" / GONE).write_text(text, encoding="utf-8")
    ctx = replace(
        ctx,
        artifact_dir=tmp_path / "artifacts",
        changed_files=(*ctx.changed_files, ChangedFile(GONE, "removed")),
    )
    tool = _Gitleaks()
    config = ScanConfig(runner=tool)
    run = scan_one(ctx, Scanner.GITLEAKS, config=config)
    return assemble_scan(ctx, (run,), config=config), tool


@pytest.mark.parametrize(
    ("text", "unsafe", "refs"),
    [("check(a)\n", (PATH,), 2), ("SECRET = 2\n", (GONE, PATH), 2), ("FAIL\n", (GONE, PATH), 1)],
    ids=["clean", "a-secret", "the-scan-fails"],
)
def test_deleted_files_are_scanned_apart_and_change_no_finding(
    tmp_path: Path, text: str, unsafe: tuple[str, ...], refs: int
) -> None:
    """Their text can go to a model. The old secret of the other file stays old."""
    result, tool = _with_deleted(tmp_path, text)
    assert tool.trees == [[PATH], [PATH], [GONE]]
    assert result.base_secret_files == unsafe
    assert len(result.sarif_refs) == refs, "the output of each call that ended is kept"
    secrets = [f for f in result.findings if f.finding_class is FindingClass.SECRET]
    assert [(f.file, f.novelty) for f in secrets] == [(PATH, Novelty.PRE_EXISTING)]
    assert not [f for f in result.findings if f.kind is FindingKind.TOOL_TIMEOUT]


def test_only_deleted_files_with_a_valid_path_are_scanned_apart(tmp_path: Path) -> None:
    changed = (
        ChangedFile(GONE, "removed"),
        ChangedFile(GONE, "removed"),
        ChangedFile("app/a.py", "removed"),
        ChangedFile("../out.py", "removed"),
        ChangedFile(PATH, "modified"),
    )
    ctx = replace(_ctx(tmp_path), changed_files=changed, artifact_dir=tmp_path / "artifacts")
    entries = classify_changed(ctx)
    assert deleted_targets(entries) == (Target("app/a.py", "app/a.py"), Target(GONE, GONE))
    other = scan_one(ctx, Scanner.BANDIT, config=ScanConfig(runner=_Gitleaks()))
    assert other.head is not None and other.deleted is None, "no other scanner reads them"


NOT_READ = ["x.zip", "conf.zip.py", "X.ZIP.py", "a/b.tar.gz", "m.br", "m.brx.yaml", "x.lz", "x.7z"]
READ = ["zip.py", "a.zip/x.py", "b.tar.d/y.py", "x.lzx.py", "tar", "app/barrier.py", "x.py"]


def test_a_file_named_like_an_archive_counts_as_one_with_a_secret(tmp_path: Path) -> None:
    """Gitleaks says nothing about these and reads the others; tried with the pinned version."""
    base = _side(Side.BASE, targets=(PATH, *NOT_READ, *READ))
    result = _scan(tmp_path, ScannerRun(Scanner.GITLEAKS, _side(Side.HEAD), base))
    assert result.base_secret_files == tuple(sorted(NOT_READ))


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
