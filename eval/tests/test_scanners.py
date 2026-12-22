"""The scan stage as a system of its own. Only the test marked ``integration`` starts a scanner."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from datetime import date
from pathlib import Path

import pytest

from crossguard_contracts import DEFAULT_SEVERITY_MAP, Conclusion, Finding, FindingKind, Manifest
from crossguard_eval import scanners
from crossguard_eval.errors import EvalError
from crossguard_eval.material import ExperimentCases
from crossguard_eval.runner import run_cases
from crossguard_eval.scanners import RawScanners, rules_revision
from crossguard_eval.store import OutcomeKind, create_run, describe_run, open_run
from crossguard_eval.system import (
    ChangedFile,
    ChangeStatus,
    PullRequestMaterial,
    System,
    SystemIdentity,
)
from crossguard_pipeline import ReviewContext
from crossguard_pipeline.scanning import SEMGREP_RULES_ENV
from crossguard_pipeline.types import ScanResult

type MakeE1Cases = Callable[..., ExperimentCases]
type MakeFinding = Callable[..., Finding]

COMMIT = "c" * 40


def raw(scan: Callable[[ReviewContext], ScanResult]) -> RawScanners:
    return RawScanners(scan, lambda: COMMIT)


@pytest.fixture
def material(tmp_path: Path) -> PullRequestMaterial:
    base, head = tmp_path / "base", tmp_path / "head"
    base.mkdir()
    head.mkdir()
    return PullRequestMaterial(
        repo="some-owner/some-name",
        number=12,
        attempt=3,
        base_sha="a" * 40,
        head_sha="b" * 40,
        base_dir=base,
        head_dir=head,
        diff=b"",
        changed_files=(
            ChangedFile(path="one.py", status=ChangeStatus.ADDED),
            ChangedFile(path="two.py", status=ChangeStatus.MODIFIED),
            ChangedFile(path="three.py", status=ChangeStatus.REMOVED),
        ),
        manifest=None,
    )


def test_the_scan_gets_a_context_made_from_the_pull_request_alone(
    material: PullRequestMaterial,
) -> None:
    seen: list[ReviewContext] = []

    def scan(ctx: ReviewContext) -> ScanResult:
        assert ctx.artifact_dir is not None
        assert list(ctx.artifact_dir.iterdir()) == []
        (ctx.artifact_dir / "raw.json").write_text("quotes a file")
        seen.append(ctx)
        return ScanResult()

    record = raw(scan).review(material).record
    [ctx] = seen
    assert ctx.pr.run_id == record.run_id == f"pr:some-owner/some-name:12:{'b' * 40}:3"
    assert (ctx.pr.base_sha, ctx.merge_base_sha) == ("a" * 40, "a" * 40)
    assert ctx.head_dir == material.head_dir
    assert ctx.merge_base_dir == ctx.default_branch_dir == material.base_dir
    assert [(each.path, each.status) for each in ctx.changed_files] == [
        ("one.py", "added"),
        ("two.py", "modified"),
        ("three.py", "removed"),
    ]
    assert ctx.manifest is None
    assert ctx.allowlist.user_ids == {ctx.pr.author_id}
    assert ctx.allowlist.repository_ids == {ctx.pr.repo_id}
    assert ctx.allowlist.installation_ids == {ctx.pr.installation_id}
    assert ctx.artifact_dir is not None
    assert not ctx.artifact_dir.exists()


def test_the_raw_output_is_gone_when_the_scan_fails_too(material: PullRequestMaterial) -> None:
    seen: list[Path | None] = []

    def scan(ctx: ReviewContext) -> ScanResult:
        seen.append(ctx.artifact_dir)
        raise RuntimeError

    with pytest.raises(RuntimeError):
        raw(scan).review(material)
    [directory] = seen
    assert directory is not None
    assert not directory.exists()


def test_the_manifest_of_the_pull_request_is_read(material: PullRequestMaterial) -> None:
    seen: list[Manifest | None] = []

    def scan(ctx: ReviewContext) -> ScanResult:
        seen.append(ctx.manifest)
        return ScanResult()

    raw(scan).review(replace(material, manifest=b'schema_version: "1"\n'))
    assert seen == [Manifest()]


def test_the_findings_are_stored_as_they_are_and_a_tool_error_is_incomplete(
    e1_cases: MakeE1Cases, make_finding: MakeFinding, tmp_path: Path
) -> None:
    found = make_finding("one:1")
    broken = make_finding("two:1", kind=FindingKind.TOOL_ERROR, file=None, lines=None, cwe=None)
    answers = iter(
        [
            ScanResult(findings=(found,), files_not_analysed=("x.bin",)),
            ScanResult(findings=(broken,)),
        ]
    )
    system: System = raw(lambda ctx: next(answers))
    cases = e1_cases(((1, "cmdi", True, 78), (2, "hash", False, 328)))
    description = describe_run(cases, cases.cases, system.identity, date(2026, 1, 2))
    stored = create_run(tmp_path, description)
    run_cases(stored, cases, system, lambda line: None)
    run = open_run(stored.directory)
    kinds = [run.kind(stored.case.case_id) for stored in run.description.cases]
    assert kinds == [OutcomeKind.COMPLETED, OutcomeKind.INCOMPLETE]
    [completed] = run.completed()
    record = completed.review.record
    assert record.findings == [found]
    assert record.findings[0].resolution is None
    assert record.files_not_analysed == ["x.bin"]
    assert record.verdict_envelopes == []
    assert record.would_conclude is Conclusion.NEUTRAL


def test_the_identity_names_the_commit_and_the_rules() -> None:
    assert raw(lambda ctx: ScanResult()).identity == SystemIdentity(
        name="raw-scanners",
        version=COMMIT,
        rule_revision=rules_revision(),
        model=None,
        has_gate=False,
    )


def test_the_rule_revision_follows_the_map_the_pins_and_the_extra_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(SEMGREP_RULES_ENV, raising=False)
    seen = [rules_revision()]
    assert rules_revision() == seen[0]
    monkeypatch.setattr(scanners, "TOOL_PINS", {"bandit": "0.0.1"})
    seen.append(rules_revision())
    rules = tmp_path / "rules"
    rules.mkdir()
    monkeypatch.setenv(SEMGREP_RULES_ENV, str(rules))
    seen.append(rules_revision())
    (rules / "a.yaml").write_text("rules: []\n")
    seen.append(rules_revision())
    (rules / "a.yaml").write_text("rules: [1]\n")
    seen.append(rules_revision())
    (rules / "a.yaml").rename(rules / "b.yaml")
    seen.append(rules_revision())
    monkeypatch.setattr(
        scanners,
        "DEFAULT_SEVERITY_MAP",
        DEFAULT_SEVERITY_MAP.model_copy(update={"revision": "other.1"}),
    )
    seen.append(rules_revision())
    assert len(set(seen)) == len(seen)
    assert seen[-1].startswith("other.1+")

    monkeypatch.setenv(SEMGREP_RULES_ENV, str(tmp_path / "absent"))
    with pytest.raises(EvalError, match="does not exist"):
        rules_revision()


@pytest.mark.integration
def test_the_real_scanners_find_a_shell_call(material: PullRequestMaterial) -> None:
    source = "import subprocess\n\n\ndef f(name):\n    subprocess.call('ls ' + name, shell=True)\n"
    (material.head_dir / "one.py").write_text(source)
    changed = (ChangedFile(path="one.py", status=ChangeStatus.ADDED),)
    system = RawScanners(commit=lambda: COMMIT)
    record = system.review(replace(material, changed_files=changed)).record
    assert {finding.kind for finding in record.findings} == {FindingKind.SCANNER_FINDING}
    assert {finding.tool for finding in record.findings} >= {"bandit"}
    assert {finding.cwe for finding in record.findings} == {"CWE-78"}
