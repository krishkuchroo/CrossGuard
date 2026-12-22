"""The pipeline's own ``run_review`` behind the system interface, from the command to the report.

The pipeline runs with the fakes of the testkit, and the list of changed files is left empty on
purpose, so that no scanner starts. The tests show that the shapes fit, and nothing about quality.
"""

from __future__ import annotations

import subprocess
from datetime import date
from pathlib import Path
from typing import NoReturn, get_args, get_type_hints

import pytest

from crossguard_contracts import DEFAULT_SEVERITY_MAP, Conclusion, FindingKind, Manifest
from crossguard_eval import cli
from crossguard_eval.cli import main
from crossguard_eval.fetching import EvalContext
from crossguard_eval.report import Report
from crossguard_eval.scoring.rows import Measure, Missing
from crossguard_eval.store import open_run
from crossguard_eval.system import (
    ChangeStatus,
    PullRequestMaterial,
    Review,
    SystemIdentity,
)
from crossguard_pipeline import PullRequestRef, ReviewContext, run_review
from crossguard_pipeline.types import ChangedFile
from crossguard_testkit import skeleton_ports

DAY = "2026-01-02"
NAME = "pipeline-skeleton"
PULL_REQUESTS = {
    Measure.VULNERABLE_BLOCKED,
    Measure.VULNERABLE_BLOCKED_OR_PERSON,
    Measure.TRAP_BLOCKED,
    Measure.TRAP_NEEDS_PERSON,
    Measure.HUMAN_TOUCH_RATE,
}


class PipelineSystem:
    """Fills the context of the pipeline from what a system is given, and from nothing else."""

    identity = SystemIdentity(
        name=NAME,
        version="0",
        rule_revision=DEFAULT_SEVERITY_MAP.revision,
        model=None,
        has_gate=True,
    )

    def __init__(self, artifact_dir: Path) -> None:
        self.asked: list[int] = []
        self._artifact_dir = artifact_dir

    def review(self, pull_request: PullRequestMaterial) -> Review:
        self.asked.append(pull_request.number)
        manifest = pull_request.manifest
        context = ReviewContext(
            pr=PullRequestRef(
                repo=pull_request.repo,
                pr_number=pull_request.number,
                head_sha=pull_request.head_sha,
                base_sha=pull_request.base_sha,
                attempt=pull_request.attempt,
                # Invented: only an installation on GitHub has them.
                repo_id=1,
                head_repo_id=1,
                author_id=2,
                installation_id=3,
                base_ref="main",
            ),
            manifest=None if manifest is None else Manifest.from_yaml(manifest.decode()),
            head_dir=pull_request.head_dir,
            merge_base_dir=pull_request.base_dir,
            default_branch_dir=pull_request.base_dir,
            merge_base_sha=pull_request.base_sha,
            changed_files=(),
            artifact_dir=self._artifact_dir,
        )
        return Review(run_review(context, skeleton_ports()).record)


@pytest.fixture
def system(tmp_path: Path) -> PipelineSystem:
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    return PipelineSystem(artifacts)


@pytest.fixture
def results(tmp_path: Path) -> Path:
    return tmp_path / "results"


@pytest.fixture
def no_process(e1_context: EvalContext, monkeypatch: pytest.MonkeyPatch) -> None:
    """After the fetch of the fixture nothing starts a process, so no scanner either."""

    def refuse(*args: object, **kwargs: object) -> NoReturn:
        raise AssertionError("a run started a process")

    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(cli, "utc_today", lambda: date.fromisoformat(DAY))


def run(ctx: EvalContext, results: Path, system: PipelineSystem) -> int:
    directories = ["--cache-dir", str(ctx.layout.root), "--results-dir", str(results)]
    return main(
        ["run", "e1", "--system", NAME, *directories],
        git=ctx.git,
        pins_dir=ctx.pins_dir,
        systems={NAME: lambda: system},
    )


@pytest.mark.usefixtures("no_process")
def test_the_record_of_the_pipeline_is_accepted_stored_and_reported(
    e1_context: EvalContext, results: Path, system: PipelineSystem
) -> None:
    assert run(e1_context, results, system) == 0
    assert sorted(system.asked) == [1, 2]
    completed = open_run(results / DAY / f"e1-{NAME}").completed()
    assert len(completed) == 2
    for case in completed:
        record = case.review.record
        assert [finding.kind for finding in record.findings] == [FindingKind.MANIFEST_MISSING]
        assert record.would_conclude is Conclusion.FAILURE

    report = Report.model_validate_json((results / DAY / "report.json").read_bytes())
    [reported] = report.runs
    assert reported.system == PipelineSystem.identity
    [row] = [row for row in reported.rows if row.measure is Measure.CASES_COMPLETED]
    assert (row.k, row.n) == (2, 2)
    # The pipeline blocks for the missing manifest alone.
    whole = [row for row in reported.rows if row.measure in PULL_REQUESTS]
    assert {row.measure for row in whole} == PULL_REQUESTS
    assert {(row.value, row.missing) for row in whole} == {(None, Missing.NO_VALID_MANIFEST)}
    assert {row.rule_revision for row in reported.rows} == {DEFAULT_SEVERITY_MAP.revision}


@pytest.mark.usefixtures("no_process")
def test_a_stored_record_of_the_pipeline_is_not_asked_for_again(
    e1_context: EvalContext, results: Path, system: PipelineSystem
) -> None:
    def outcomes() -> dict[str, bytes]:
        directory = results / DAY / f"e1-{NAME}" / "outcomes"
        return {path.name: path.read_bytes() for path in directory.iterdir()}

    assert run(e1_context, results, system) == 0
    before = outcomes()
    assert len(before) == 2
    system.asked.clear()
    assert run(e1_context, results, system) == 0
    assert system.asked == []
    assert outcomes() == before


def test_the_pipeline_knows_every_status_of_a_changed_file() -> None:
    known = get_args(get_type_hints(ChangedFile)["status"])
    assert {status.value for status in ChangeStatus} <= set(known)
