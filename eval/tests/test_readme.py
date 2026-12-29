"""The README agrees with the pin files and with the command line.

Its table was filled in by hand, so a pin that changes has to turn this red until it follows.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

import crossguard_eval
from crossguard_eval.cli import SUITE_ORDER, main
from crossguard_eval.cve.lock import CRITERIA, CVE_SUITES, load_lock
from crossguard_eval.pinfile import LicenceRef, load_pin
from crossguard_eval.suites import SUITES

README = (Path(__file__).parents[1] / "README.md").read_text("utf-8")


def recorded(suite: str) -> tuple[str, str, list[LicenceRef], str]:
    """Repository, commit, licences and counts, as the pin file has them."""
    for cve in CVE_SUITES:
        if suite != cve:
            continue
        lock = load_lock(suite=cve)
        assert lock.selection is not None
        counts = f"{lock.selection.counts.accepted} accepted advisories"
        return lock.repo, lock.commit, lock.licences, counts
    pin = load_pin(suite)
    counts = "not measured" if pin.measured is None else pin.measured.counts.headline()
    return pin.repo, pin.commit, pin.licences, counts


def pin_table() -> dict[str, list[str]]:
    """The cells of each row that starts with a suite name, by that name."""
    rows = [
        [cell.strip() for cell in line.strip("|").split("|")]
        for line in README.splitlines()
        if re.match(r"\| `[a-z0-9-]+` \| \[", line)
    ]
    assert len({row[0] for row in rows}) == len(rows)
    return {row[0].strip("`"): row for row in rows}


def test_the_table_has_one_row_per_suite_in_order() -> None:
    assert tuple(pin_table()) == SUITE_ORDER


@pytest.mark.parametrize("suite", SUITE_ORDER)
def test_a_row_says_what_the_pin_says(suite: str) -> None:
    repo, commit, licences, counts = recorded(suite)
    _, repo_cell, commit_cell, licence_cell, counts_cell, adapter_cell = pin_table()[suite]
    assert repo_cell == f"[{repo}](https://github.com/{repo})"
    assert commit_cell == f"`{commit}`"
    named = [part.split(" ")[0] for part in licence_cell.split(", ")]
    assert named == [licence.spdx for licence in licences]
    assert counts_cell == counts
    has_adapter = suite not in SUITES or SUITES[suite].gap is None
    assert adapter_cell == ("yes" if has_adapter else "no")


def test_the_limits_of_the_selection_are_those_of_its_criteria() -> None:
    text = " ".join(README.split())
    assert (
        f"at most {CRITERIA.max_changed_files} changed files, and at most "
        f"{CRITERIA.max_python_changed_lines} changed lines in {CRITERIA.min_python_files} to "
        f"{CRITERIA.max_python_files} Python source files"
    ) in text
    assert (
        f"at most {CRITERIA.max_accepted_per_package} per package and "
        f"{CRITERIA.max_accepted} in total"
    ) in text


@pytest.mark.parametrize("columns", ["80", "30"])
def test_every_command_is_described(
    columns: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # argparse puts a name that leaves no room for its text on a line of its own. How long that is
    # depends on the version of Python; in a narrow terminal it is every name.
    monkeypatch.setenv("COLUMNS", columns)
    with pytest.raises(SystemExit) as caught:
        main(["--help"])
    assert caught.value.code == 0
    commands = re.findall(r"^    ([a-z-]+)(?:  |$)", capsys.readouterr().out, re.MULTILINE)
    assert {"suites", "fetch", "cve-select"} <= set(commands)
    assert [name for name in commands if f"crossguard-eval {name}" not in README] == []


def test_every_exported_name_is_listed() -> None:
    assert [name for name in crossguard_eval.__all__ if f"`{name}`" not in README] == []
