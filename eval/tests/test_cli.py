"""The command line: arguments, exit status, and what ``suites`` prints."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any, NoReturn

import pytest

from crossguard_eval import cli
from crossguard_eval.cache import CACHE_VARIABLE
from crossguard_eval.cli import SUITE_ORDER, main
from crossguard_eval.cve.lock import CVE_SUITES, load_lock, write_lock
from crossguard_eval.pinfile import default_pins_dir
from crossguard_eval.suites import SUITES

SUITE = "owasp-benchmark-python"
COMMIT = "a" * 40


@pytest.fixture
def pins_dir(tmp_path: Path) -> Path:
    """A copy of the shipped pins, with a CVE lock that has no selection."""
    directory = tmp_path / "pins"
    shutil.copytree(default_pins_dir(), directory)
    write_lock(load_lock().model_copy(update={"commit": COMMIT, "selection": None}), directory)
    return directory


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
        ["count", "all"],
        ["adapt", "all"],
        ["pin", "all", "--commit", COMMIT],
        ["fetch", SUITE, "--unknown"],
        ["suites", SUITE],
        ["suites", "--cache-dir", "somewhere"],
        ["cve-select"],
        ["cve-select", "cve"],
        ["run"],
        ["run", "e9"],
        ["run", "owasp-benchmark-python"],
        ["run", "e1", "--system", "nonsense"],
        ["run", "e1", "--case"],
        ["run", "e1", "--new", "--retry-failed"],
    ],
)
def test_wrong_usage_gives_status_2(
    arguments: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as caught:
        main(arguments)
    assert caught.value.code == 2
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("suite", CVE_SUITES)
def test_a_cve_lock_is_not_written_by_pin(suite: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main(["pin", suite, "--commit", COMMIT])
    assert caught.value.code == 2
    assert "crossguard-eval cve-select" in capsys.readouterr().err


def test_an_interrupt_from_the_keyboard_gives_one_line_and_status_130(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupt(pins_dir: Path) -> NoReturn:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_print_suites", interrupt)
    assert main(["suites"]) == 130
    assert capsys.readouterr() == ("", "crossguard-eval: interrupted\n")


def test_the_help_names_every_exit_status(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["--help"])
    text = capsys.readouterr().out
    _, _, statuses = text.partition("exit status:")
    assert re.findall(r"\b\d+\b", statuses) == ["0", "1", "2", "129", "130", "143"]


def suites_lines(pins_dir: Path, capsys: pytest.CaptureFixture[str]) -> dict[str, str]:
    """What ``suites`` prints, one line per suite, by the name of the suite."""
    assert main(["suites"], pins_dir=pins_dir) == 0
    printed = capsys.readouterr().out.splitlines()
    lines = {line.split("  ")[0]: line for line in printed}
    assert len(lines) == len(printed)
    assert tuple(lines) == SUITE_ORDER
    return lines


def test_suites_says_that_a_pin_is_not_measured(
    pins_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_pin_file(pins_dir, None)
    lines = suites_lines(pins_dir, capsys)
    assert lines["cve"] == f"cve  github/advisory-database@{COMMIT}  CC-BY-4.0  not measured"
    assert lines[SUITE] == f"{SUITE}  some-owner/some-name@{COMMIT}  MIT, CC-BY-4.0  not measured"


def test_suites_marks_the_suites_without_an_adapter(
    pins_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = suites_lines(pins_dir, capsys)
    marked = {name for name, line in lines.items() if "adapter: contract gap" in line}
    assert marked == {name for name, tools in SUITES.items() if tools.gap is not None}
    assert "agentdojo" in marked
    assert marked.isdisjoint({SUITE, "cve", "redcode-exec"})


def test_suites_shows_the_recorded_counts(
    tmp_path: Path,
    pins_dir: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A pin says it all: no cache is looked for, not even an unusable one.
    monkeypatch.setenv(CACHE_VARIABLE, str(tmp_path / "file" / "below"))
    (tmp_path / "file").write_text("")
    write_pin_file(
        pins_dir,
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
    assert suites_lines(pins_dir, capsys)[SUITE] == (
        f"{SUITE}  some-owner/some-name@{COMMIT}  MIT, CC-BY-4.0  "
        "3 cases, 1 real, 2 false-positive traps, 1 categories, 1 CWEs"
    )


@pytest.mark.parametrize("name", [SUITE, "cve"])
def test_suites_refuses_a_broken_pin(
    pins_dir: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    (pins_dir / f"{name}.json").write_text("{}")
    assert main(["suites"], pins_dir=pins_dir) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("crossguard-eval: ")
    assert captured.err.count("\n") == 1
