"""``crossguard review --event`` prints a conclusion."""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_cli.main import main
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST, PULL_REQUEST_OPENED

CONCLUSIONS = {"success", "failure", "neutral", "action_required"}


def test_review_prints_the_conclusion(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["review", "--event", str(PULL_REQUEST_OPENED)]) == 0
    last = capsys.readouterr().out.rstrip().splitlines()[-1]
    assert last.removeprefix("conclusion: ") in CONCLUSIONS


def test_review_with_a_shadow_manifest(capsys: pytest.CaptureFixture[str]) -> None:
    args = ["review", "--event", str(PULL_REQUEST_OPENED), "--manifest", str(EXAMPLE_MANIFEST)]
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "would conclude: " in out
    assert out.rstrip().endswith("conclusion: neutral")


def test_review_refuses_an_unreadable_event(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "event.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main(["review", "--event", str(bad)]) == 2
    assert "cannot read event" in capsys.readouterr().err
