"""The command line: arguments, exit status, and what ``suites`` prints."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from crossguard_eval.cache import CACHE_VARIABLE
from crossguard_eval.cli import main

SUITE = "owasp-benchmark-python"
COMMIT = "a" * 40


def write_pin_file(pins_dir: Path, measured: dict[str, Any] | None) -> None:
    pin = {
        "suite": SUITE,
        "repo": "some-owner/some-name",
        "commit": COMMIT,
        "licences": [
            {"spdx": "MIT", "path": "LICENSE", "covers": "code"},
            {"spdx": "CC-BY-4.0", "path": "data/LICENSE", "covers": "data"},
        ],
        "export_paths": [],
        "measured": measured,
    }
    (pins_dir / f"{SUITE}.json").write_text(json.dumps(pin))


@pytest.mark.parametrize(
    "arguments",
    [
        [],
        ["unknown"],
        ["fetch"],
        ["count"],
        ["adapt"],
        ["fetch", "nonsense"],
        ["count", "nonsense"],
        ["adapt", "nonsense"],
        ["fetch", SUITE, "--unknown"],
        ["suites", SUITE],
        ["suites", "--cache-dir", "somewhere"],
    ],
)
def test_wrong_usage_gives_status_2(
    arguments: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as caught:
        main(arguments)
    assert caught.value.code == 2
    assert capsys.readouterr().out == ""


def test_suites_says_that_a_pin_is_not_measured(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_pin_file(tmp_path, None)
    assert main(["suites"], pins_dir=tmp_path) == 0
    assert capsys.readouterr().out == (
        f"{SUITE}  some-owner/some-name@{COMMIT}  MIT, CC-BY-4.0  not measured\n"
    )


def test_suites_shows_the_recorded_counts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # A pin says it all: no cache is looked for, not even an unusable one.
    monkeypatch.setenv(CACHE_VARIABLE, str(tmp_path / "file" / "below"))
    (tmp_path / "file").write_text("")
    write_pin_file(
        tmp_path,
        {
            "commit_date": "2026-01-02",
            "export": {
                "tree_sha256": "b" * 64,
                "file_count": 5,
                "total_bytes": 100,
                "skipped_symlinks": 0,
                "skipped_submodules": 0,
            },
            "licence_sha256": {"LICENSE": "c" * 64, "data/LICENSE": "d" * 64},
            "counts": {
                "kind": SUITE,
                "cases": 3,
                "real": 1,
                "false_positive_traps": 2,
                "categories": {"cmdi": {"total": 3, "real": 1, "false": 2}},
                "cwes": 1,
            },
        },
    )
    assert main(["suites"], pins_dir=tmp_path) == 0
    assert capsys.readouterr().out == (
        f"{SUITE}  some-owner/some-name@{COMMIT}  MIT, CC-BY-4.0  "
        "3 cases, 1 real, 2 false-positive traps, 1 categories, 1 CWEs\n"
    )


def test_suites_refuses_a_broken_pin(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / f"{SUITE}.json").write_text("{}")
    assert main(["suites"], pins_dir=tmp_path) == 1
    captured = capsys.readouterr()
    assert captured.err.startswith("crossguard-eval: ")
    assert captured.err.count("\n") == 1
