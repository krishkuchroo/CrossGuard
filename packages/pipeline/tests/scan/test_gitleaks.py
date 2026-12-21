"""Gitleaks end to end, replayed from a recording of the pinned binary."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

from crossguard_contracts import FindingClass, FindingKind, Novelty, Severity
from crossguard_pipeline.scanning import (
    ReplayRunner,
    ScanConfig,
    Scanner,
    case_context,
    materialize_case,
)
from crossguard_pipeline.scanning.gitleaks import gitleaks_region
from crossguard_pipeline.scanning.replay import secret_value
from crossguard_pipeline.stages import scan, scan_one
from crossguard_pipeline.types import ScanResult

CASE = Path(__file__).resolve().parent.parent / "fixtures" / "recordings" / "gitleaks_secrets"
PLANTED = {
    "config/app.cfg": ("github_pat", "stripe_live"),
    "first_line.txt": ("stripe_live_2",),
    "keys/deploy.pem": ("private_key",),
    "notes/allowed.md": ("github_pat_2",),
}


def _run(tmp_path: Path) -> tuple[ScanResult, ReplayRunner, Path, Path]:
    case = materialize_case(CASE, tmp_path / "case")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    replay = ReplayRunner(CASE)
    result = scan(case_context(case, artifact_dir=artifacts), config=ScanConfig(runner=replay))
    return result, replay, case.head, artifacts


def test_recorded_gitleaks_run_becomes_findings(tmp_path: Path) -> None:
    result, replay, _, artifacts = _run(tmp_path)
    assert replay.mismatches == []

    scanner_findings = [f for f in result.findings if f.kind is FindingKind.SCANNER_FINDING]
    assert len(scanner_findings) == 6
    for finding in scanner_findings:
        assert finding.tool == "gitleaks"
        assert finding.finding_class is FindingClass.SECRET
        assert finding.cwe == "CWE-798"
        assert finding.severity is Severity.MEDIUM
        assert finding.tool_severity == "warning"
        assert finding.sarif_ref is not None
        ref = finding.sarif_ref.split("#", 1)[0]
        assert ref in result.sarif_refs
        assert finding.sarif_ref.startswith(f"{ref}#/runs/0/results/")
        digest = ref.removeprefix("sha256:")
        assert (artifacts / f"{digest}.sarif.json").is_file()

    by_file: dict[str, list[tuple[int, Novelty, str]]] = {}
    for finding in scanner_findings:
        assert finding.file is not None and finding.lines is not None
        by_file.setdefault(finding.file, []).append(
            (finding.lines.start, finding.novelty, finding.rule_id)
        )
    app = sorted(by_file["config/app.cfg"])
    assert app == [
        (5, Novelty.PRE_EXISTING, "github-pat"),
        (8, Novelty.NEW, "stripe-access-token"),
        (9, Novelty.NEW, "github-pat"),
    ]
    for added in ("first_line.txt", "keys/deploy.pem", "notes/allowed.md"):
        assert [n for _, n, _ in by_file[added]] == [Novelty.NEW]
    assert by_file["first_line.txt"][0][0] == 1
    assert by_file["notes/allowed.md"][0][2] == "github-pat"


def test_each_finding_hashes_the_planted_value(tmp_path: Path) -> None:
    result, _, head, artifacts = _run(tmp_path)
    for finding in result.findings:
        if finding.kind is not FindingKind.SCANNER_FINDING:
            continue
        assert finding.file is not None and finding.sarif_ref is not None
        ref, pointer = finding.sarif_ref.split("#", 1)
        sarif = json.loads((artifacts / f"{ref.removeprefix('sha256:')}.sarif.json").read_text())
        index = int(pointer.rsplit("/", 1)[1])
        region = sarif["runs"][0]["results"][index]["locations"][0]["physicalLocation"]["region"]
        lines = (head / finding.file).read_bytes().split(b"\n")
        matched = gitleaks_region(
            lines,
            region["startLine"],
            region["startColumn"],
            region["endLine"],
            region["endColumn"],
        )
        assert matched is not None
        values = [secret_value(name).encode() for name in PLANTED[finding.file]]
        assert any(value in matched for value in values)


def test_no_secret_value_reaches_findings_or_coverage(tmp_path: Path) -> None:
    result, _, _, _ = _run(tmp_path)
    dumped = json.dumps(
        {
            "findings": [f.model_dump(mode="json") for f in result.findings],
            "coverage": [dataclasses.asdict(c) for c in result.coverage],
        }
    )
    for names in PLANTED.values():
        for name in names:
            for line in secret_value(name).splitlines():
                assert line not in dumped


def test_every_changed_file_has_one_ledger_entry(tmp_path: Path) -> None:
    result, _, _, _ = _run(tmp_path)
    files = [entry.file for entry in result.coverage]
    assert sorted(files) == sorted(PLANTED)
    for entry in result.coverage:
        assert "gitleaks" in entry.scanned_by


def test_finding_ids_are_unique_and_stable(tmp_path: Path) -> None:
    first, _, _, _ = _run(tmp_path / "one")
    second, _, _, _ = _run(tmp_path / "two")
    ids = [f.finding_id for f in first.findings]
    assert len(set(ids)) == len(ids)
    assert ids == [f.finding_id for f in second.findings]


def test_no_changed_files_is_an_empty_result(tmp_path: Path) -> None:
    case = materialize_case(CASE, tmp_path / "case")
    ctx = dataclasses.replace(case_context(case, artifact_dir=tmp_path), changed_files=())
    assert scan(ctx) == ScanResult()


def test_scanner_with_no_applicable_file_has_no_head_run(tmp_path: Path) -> None:
    case = materialize_case(CASE, tmp_path / "case")
    ctx = case_context(case, artifact_dir=tmp_path / "artifacts")
    run = scan_one(ctx, Scanner.SEMGREP, config=ScanConfig(runner=ReplayRunner(CASE)))
    assert run.head is None
