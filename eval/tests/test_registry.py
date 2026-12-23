"""The registered systems: the arms need a model, and the control finds nothing."""

from __future__ import annotations

from collections.abc import Callable
from importlib.metadata import version
from pathlib import Path

import pytest

from crossguard_contracts import AnalysisNotObtainedReason, Conclusion, RunRecord
from crossguard_eval.errors import EvalError
from crossguard_eval.pipeline import ARMS, Arm
from crossguard_eval.registry import CONTROLS, DEFAULT_SYSTEM, SYSTEMS, make_system
from crossguard_eval.system import (
    ChangedFile,
    ChangeStatus,
    PullRequestMaterial,
    Review,
    System,
    SystemIdentity,
    SystemNotConnected,
)

type MakeRecord = Callable[..., RunRecord]
type MakeScripted = Callable[..., System]


@pytest.fixture
def material(tmp_path: Path) -> PullRequestMaterial:
    return PullRequestMaterial(
        repo="some-owner/some-name",
        number=12,
        attempt=3,
        base_sha="a" * 40,
        head_sha="b" * 40,
        base_dir=tmp_path / "base",
        head_dir=tmp_path / "head",
        diff=b"",
        changed_files=(ChangedFile(path="app.py", status=ChangeStatus.MODIFIED),),
        manifest=None,
    )


def test_the_control_finds_nothing(material: PullRequestMaterial) -> None:
    system = make_system("silent-control")
    assert system.identity == SystemIdentity(
        name="silent-control",
        version=version("crossguard-eval"),
        rule_revision="none",
        model=None,
        has_gate=True,
    )
    review = system.review(material)
    record = review.record
    assert RunRecord.model_validate_json(record.model_dump_json()) == record
    assert record.run_id == f"pr:some-owner/some-name:12:{'b' * 40}:3"
    run = record.run
    assert (run.repo, run.pr_number, run.head_sha, run.attempt) == (
        "some-owner/some-name",
        12,
        "b" * 40,
        3,
    )
    assert record.findings == []
    assert record.would_conclude is record.published_conclusion is Conclusion.SUCCESS
    assert record.analysis_obtained is False
    assert record.analysis_not_obtained_reason is AnalysisNotObtainedReason.NOT_CALLED_FOR
    assert review.usage == ()


@pytest.mark.parametrize("arm", ARMS, ids=lambda arm: arm.name)
def test_an_arm_is_refused_until_its_model_is_named(
    arm: Arm, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(arm.variable, raising=False)
    with pytest.raises(SystemNotConnected, match=f"{arm.variable} names no model"):
        make_system(arm.name)


def test_the_controls_are_registered_and_none_is_the_default() -> None:
    assert SYSTEMS.keys() == {
        "crossguard",
        "crossguard-no-manifest",
        "crossguard-cheaper",
        "crossguard-local",
        "raw-scanners",
        "silent-control",
    }
    assert SYSTEMS.keys() > CONTROLS
    assert DEFAULT_SYSTEM in SYSTEMS
    assert DEFAULT_SYSTEM not in CONTROLS


def test_a_name_that_is_not_registered_is_refused() -> None:
    with pytest.raises(EvalError, match="there is no system nonsense"):
        make_system("nonsense")


def test_a_system_under_the_name_of_another_is_refused(
    make_scripted: MakeScripted, make_record: MakeRecord, material: PullRequestMaterial
) -> None:
    def answer(pull_request: PullRequestMaterial) -> Review:
        return Review(make_record(pull_request))

    system = make_scripted(answer)
    assert make_system("scripted", {"scripted": lambda: system}).review(material).usage == ()
    with pytest.raises(EvalError, match="registered as other"):
        make_system("other", {"other": lambda: system})
