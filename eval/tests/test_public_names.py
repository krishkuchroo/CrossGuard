"""The names other code may import from ``crossguard_eval``, and what importing them costs."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

import crossguard_eval
from crossguard_eval import (
    CacheLayout,
    FetchRecord,
    load_lock,
    load_pin,
    read_cases,
    read_record,
    resolve_cache_root,
)
from crossguard_eval.cli import main
from crossguard_eval.errors import DataError
from crossguard_eval.fetching import EvalContext

type Run = Callable[[str, str], int]

SUITE = "owasp-benchmark-python"
OTHER_COMMIT = "0" * 40

# Run in a new interpreter, because this one has imported the package already. The pin and the data
# file that are read at the end show that the hook would have noticed them before.
WATCHED_IMPORT = """
import json, os, sys

seen = []

def watch(event, args):
    if event in ("subprocess.Popen", "os.fork", "os.posix_spawn", "os.system", "socket.connect"):
        seen.append(event)
    if event == "open" and f"{os.sep}pins{os.sep}" in str(args[0]):
        seen.append("pin")
    if event == "open" and f"crossguard_eval{os.sep}data{os.sep}" in str(args[0]):
        seen.append("data")

sys.addaudithook(watch)
import crossguard_eval
import crossguard_eval.scoring.families
during_import = list(seen)
crossguard_eval.load_pin("baxbench")
crossguard_eval.scoring.families.load_families()
print(json.dumps([during_import, seen]))
"""


@pytest.fixture
def run(five_suites: EvalContext) -> Run:
    def run(command: str, suite: str) -> int:
        arguments = [command, suite, "--cache-dir", str(five_suites.layout.root)]
        return main(arguments, git=five_suites.git, pins_dir=five_suites.pins_dir)

    return run


def test_the_package_exports_these_names_only() -> None:
    assert sorted(crossguard_eval.__all__) == [
        "CacheLayout",
        "FetchRecord",
        "load_lock",
        "load_pin",
        "read_cases",
        "read_record",
        "resolve_cache_root",
    ]


def test_importing_starts_no_process_and_reads_no_pin_or_data() -> None:
    done = subprocess.run(
        [sys.executable, "-c", WATCHED_IMPORT], capture_output=True, check=True, text=True
    )
    assert json.loads(done.stdout) == [[], ["pin", "data"]]


def test_from_a_suite_name_to_its_record_and_its_cases(five_suites: EvalContext, run: Run) -> None:
    for suite in (SUITE, "cve"):
        assert run("fetch", suite) == 0
        assert run("adapt", suite) == 0

    # From here on only exported names, and the directories a caller knows.
    layout = CacheLayout(resolve_cache_root(five_suites.layout.root, {}))
    found: dict[str, FetchRecord] = {}
    for suite, pin in {
        SUITE: load_pin(SUITE, five_suites.pins_dir),
        "cve": load_lock(five_suites.pins_dir),
    }.items():
        found[suite] = read_record(layout, suite, pin.commit)
        assert (found[suite].repo, found[suite].commit) == (pin.repo, pin.commit)
    assert found[SUITE].counts.headline().startswith("2 cases")
    assert found["cve"].counts.headline().startswith("1 advisories")

    assert [case.case_id for case in read_cases(layout, SUITE, found[SUITE].commit)] == [
        "owasp-bp-benchmarktest00001",
        "owasp-bp-benchmarktest00002",
    ]
    assert [case.case_id for case in read_cases(layout, "cve", found["cve"].commit)] == [
        "cve-2026-1234-fix",
        "cve-2026-1234-revert",
    ]


def copy_record(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True)
    target.write_bytes(source.read_bytes())


def test_a_record_at_the_place_of_another_is_refused(five_suites: EvalContext, run: Run) -> None:
    layout = five_suites.layout
    commit = load_pin(SUITE, five_suites.pins_dir).commit
    assert run("fetch", SUITE) == 0
    stored = layout.record_path(SUITE, commit)
    copy_record(stored, layout.record_path(SUITE, OTHER_COMMIT))
    copy_record(stored, layout.record_path("baxbench", commit))
    assert read_record(layout, SUITE, commit).suite == SUITE
    for suite, other in ((SUITE, OTHER_COMMIT), ("baxbench", commit)):
        with pytest.raises(DataError, match="another"):
            read_record(layout, suite, other)


@pytest.mark.parametrize("suite", [SUITE, "cve"])
def test_a_record_of_another_repository_is_refused(
    five_suites: EvalContext, run: Run, capsys: pytest.CaptureFixture[str], suite: str
) -> None:
    assert run("fetch", suite) == 0
    [path] = five_suites.layout.root.glob("sources/*/*/fetch-record.json")
    record = json.loads(path.read_bytes())
    path.write_text(json.dumps(record | {"repo": "some-owner/some-name"}))
    capsys.readouterr()
    assert run("count", suite) == 1
    assert "repository does not match" in capsys.readouterr().err
