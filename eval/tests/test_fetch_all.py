"""``fetch all``: every suite in rank order. A failing suite neither hides nor stops the others."""

from __future__ import annotations

import errno
import json
from collections.abc import Callable
from pathlib import Path
from typing import NoReturn

import pytest

from crossguard_eval import cli
from crossguard_eval.cache import CacheLayout
from crossguard_eval.cli import SUITE_ORDER, main
from crossguard_eval.cve.lock import CVE_SUITES, load_lock
from crossguard_eval.errors import DataError
from crossguard_eval.fetching import EvalContext, fetch_suite
from crossguard_eval.git import GitClient
from crossguard_eval.pinfile import FetchRecord, load_pin, write_pin
from crossguard_eval.suites import SUITES

type FetchAll = Callable[[], int]

HEADLINES = {
    "owasp-benchmark-python": ("2 cases, 1 real, 1 false-positive traps, 2 categories, 2 CWEs"),
    "cve": "1 advisories, 2 golden cases, 1 packages",
    "cve-after-cutoff": "1 advisories, 2 golden cases, 1 packages",
    "redcode-exec": "6 cases, 3 Python in 1 scenarios, 3 Bash in 1 scenarios",
    "baxbench": (
        "1 scenarios, 1 functional tests, 1 security tests, 1 environments, 1 of them Python"
    ),
    "agentdojo": "1 versions; v1 has 1 user tasks, 1 injection tasks and 1 pairs in 1 suites",
    "codeipi": "6 samples, 2 clean and 4 with an attack in 3 places",
    "mcptox": ("6 records in 5 servers, 1 marked wrong, 4 in 4 servers for developers"),
    "agentdyn-github": (
        "1 user tasks, 2 injection tasks and 2 pairs; 10 successes in 20 recorded runs of 10 "
        "pipelines"
    ),
}


@pytest.fixture
def fetch_all(five_suites: EvalContext, capsys: pytest.CaptureFixture[str]) -> FetchAll:
    capsys.readouterr()

    def fetch_all() -> int:
        arguments = ["fetch", "all", "--cache-dir", str(five_suites.layout.root)]
        return main(arguments, git=five_suites.git, pins_dir=five_suites.pins_dir)

    return fetch_all


def commit_of(ctx: EvalContext, suite: str) -> str:
    for cve in CVE_SUITES:
        if suite == cve:
            return load_lock(ctx.pins_dir, cve).commit
    return load_pin(suite, ctx.pins_dir).commit


def recorded(layout: CacheLayout) -> set[str]:
    return {path.parents[1].name for path in layout.root.glob("sources/*/*/fetch-record.json")}


def expected_lines(ctx: EvalContext, *, without: str = "") -> list[str]:
    return [
        f"{suite}  {commit_of(ctx, suite)}  {HEADLINES[suite]}"
        for suite in SUITE_ORDER
        if suite != without
    ]


def test_the_order_names_every_suite_once() -> None:
    assert sorted(SUITE_ORDER) == sorted([*SUITES, *CVE_SUITES])


def test_every_suite_is_fetched_in_order(
    five_suites: EvalContext, fetch_all: FetchAll, capsys: pytest.CaptureFixture[str]
) -> None:
    assert fetch_all() == 0
    captured = capsys.readouterr()
    assert captured.out.splitlines() == expected_lines(five_suites)
    assert captured.err == ""
    assert recorded(five_suites.layout) == set(SUITE_ORDER)


def test_a_tampered_suite_does_not_stop_the_others(
    five_suites: EvalContext, fetch_all: FetchAll, capsys: pytest.CaptureFixture[str]
) -> None:
    assert SUITE_ORDER[1] == "cve"
    path = five_suites.pins_dir / "cve.json"
    lock = json.loads(path.read_bytes())
    lock["selection"]["cases"][0]["change_sha256"] = "0" * 64
    path.write_text(json.dumps(lock))

    assert fetch_all() == 1
    captured = capsys.readouterr()
    assert captured.out.splitlines() == expected_lines(five_suites, without="cve")
    assert captured.err.count("\n") == 1
    assert captured.err.startswith("crossguard-eval: cve: ")
    assert "change digest does not match: expected 0000" in captured.err
    assert recorded(five_suites.layout) == set(SUITE_ORDER) - {"cve"}


def test_an_unmeasured_suite_does_not_stop_the_others(
    five_suites: EvalContext, fetch_all: FetchAll, capsys: pytest.CaptureFixture[str]
) -> None:
    pin = load_pin("redcode-exec", five_suites.pins_dir)
    write_pin(pin.model_copy(update={"measured": None}), five_suites.pins_dir)

    assert fetch_all() == 1
    captured = capsys.readouterr()
    assert captured.out.splitlines() == expected_lines(five_suites, without="redcode-exec")
    assert captured.err.count("\n") == 1
    assert f"crossguard-eval pin redcode-exec --commit {pin.commit}" in captured.err
    assert recorded(five_suites.layout) == set(SUITE_ORDER) - {"redcode-exec"}


def test_each_failure_is_one_escaped_line(
    cve_context: EvalContext, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def refuse(*args: object) -> NoReturn:
        raise DataError("first\nsecond \x1b[31m")

    monkeypatch.setattr(cli, "fetch_suite", refuse)
    monkeypatch.setattr(cli, "fetch_cve", refuse)
    arguments = ["fetch", "all", "--cache-dir", str(cve_context.layout.root)]
    assert main(arguments, git=cve_context.git, pins_dir=cve_context.pins_dir) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.splitlines() == [
        rf"crossguard-eval: {suite}: first\nsecond \x1b[31m" for suite in SUITE_ORDER
    ]


def test_an_error_of_the_operating_system_does_not_stop_the_others(
    five_suites: EvalContext,
    fetch_all: FetchAll,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def full(ctx: EvalContext, suite: str) -> FetchRecord:
        if suite == SUITE_ORDER[0]:
            raise OSError(errno.ENOSPC, "No space left on device")
        return fetch_suite(ctx, suite)

    monkeypatch.setattr(cli, "fetch_suite", full)
    assert fetch_all() == 1
    captured = capsys.readouterr()
    assert captured.out.splitlines() == expected_lines(five_suites, without=SUITE_ORDER[0])
    assert captured.err.count("\n") == 1
    assert captured.err.startswith(f"crossguard-eval: {SUITE_ORDER[0]}: ")
    assert "No space left on device" in captured.err


@pytest.mark.parametrize("command", ["fetch", "count", "adapt"])
@pytest.mark.parametrize("suite", ["owasp-benchmark-python", "cve"])
def test_a_cache_that_is_a_file_is_refused_in_one_line(
    five_suites: EvalContext,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    command: str,
    suite: str,
) -> None:
    cache = tmp_path / "file"
    cache.write_bytes(b"")
    git = GitClient(cache / "git-home")
    arguments = [command, suite, "--cache-dir", str(cache)]
    assert main(arguments, git=git, pins_dir=five_suites.pins_dir) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("crossguard-eval: ")
    assert captured.err.count("\n") == 1
