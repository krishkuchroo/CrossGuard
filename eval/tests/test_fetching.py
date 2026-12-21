"""A fetch that disagrees with its pin in one point is refused and leaves no record."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, NoReturn

import pytest

from crossguard_eval import fetching
from crossguard_eval.cache import CacheLayout
from crossguard_eval.cli import main
from crossguard_eval.errors import Mismatch
from crossguard_eval.git import GitClient
from crossguard_eval.pinfile import OwaspCounts
from crossguard_eval.suites import SUITES, SuiteTools

type Content = bytes | tuple[str, bytes] | None
type MakeRemote = Callable[[str, Sequence[Mapping[str, Content]]], list[str]]
type Pin = dict[str, Any]
type Run = Callable[[str, Pin], int]

SUITE = "owasp-benchmark-python"
REPO = "OWASP-Benchmark/BenchmarkPython"
ABSENT = "0123456789abcdef0123456789abcdef01234567"

# Written for these tests. Nothing here is a copy of a benchmark file.
FILES: dict[str, bytes] = {
    "LICENSE": b"Terms of the fixture.\n",
    "expectedresults-0.1.csv": (
        b"# test name, category, real vulnerability, cwe\n"
        b"BenchmarkTest00001,cmdi,true,78\n"
        b"BenchmarkTest00002,hash,false,328\n"
        b"BenchmarkTest00003,hash,true,328\n"
    ),
    "testcode/BenchmarkTest00001.py": b"import os\n",
    "testcode/BenchmarkTest00002.py": b"import hashlib\n",
    "testcode/BenchmarkTest00003.py": b"import hashlib\n\nprint(hashlib.md5(b'x'))\n",
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pin_for(commit: str) -> Pin:
    """The pin that agrees with FILES, worked out here and not with the code under test."""
    lines = [f"{sha256(FILES[path])}  {path}\n" for path in sorted(FILES, key=str.encode)]
    return {
        "suite": SUITE,
        "repo": REPO,
        "commit": commit,
        "licences": [{"spdx": "GPL-3.0-only", "path": "LICENSE", "covers": "everything"}],
        "export_paths": [],
        "measured": {
            "commit_date": "2026-01-02",
            "export": {
                "tree_sha256": sha256("".join(lines).encode()),
                "file_count": len(FILES),
                "total_bytes": sum(len(data) for data in FILES.values()),
                "skipped_symlinks": 0,
                "skipped_submodules": 0,
            },
            "licence_sha256": {"LICENSE": sha256(FILES["LICENSE"])},
            "counts": {
                "kind": SUITE,
                "cases": 3,
                "real": 2,
                "false_positive_traps": 1,
                "categories": {
                    "cmdi": {"total": 1, "real": 1, "false": 0},
                    "hash": {"total": 2, "real": 1, "false": 1},
                },
                "cwes": 2,
            },
        },
    }


@pytest.fixture
def commits(make_remote: MakeRemote) -> list[str]:
    """Two commits; the pin agrees with the first one only."""
    return make_remote(REPO, [FILES, {"README.md": b"Changed later.\n"}])


@pytest.fixture
def pin(commits: list[str]) -> Pin:
    return pin_for(commits[0])


@pytest.fixture
def run(tmp_path: Path, layout: CacheLayout, git_client: GitClient) -> Run:
    """Run one subcommand against the given pin."""

    def run(command: str, pin: Pin) -> int:
        pins_dir = tmp_path / "pins"
        pins_dir.mkdir(exist_ok=True)
        (pins_dir / f"{SUITE}.json").write_text(json.dumps(pin))
        arguments = [command, SUITE, "--cache-dir", str(layout.root)]
        return main(arguments, git=git_client, pins_dir=pins_dir)

    return run


def other_digest(digest: str) -> str:
    return ("0" if digest[0] != "0" else "1") + digest[1:]


def absent_commit(pin: Pin, commits: list[str]) -> None:
    pin["commit"] = ABSENT


def another_commit(pin: Pin, commits: list[str]) -> None:
    pin["commit"] = commits[1]


def tree_digest(pin: Pin, commits: list[str]) -> None:
    export = pin["measured"]["export"]
    export["tree_sha256"] = other_digest(export["tree_sha256"])


def file_count(pin: Pin, commits: list[str]) -> None:
    pin["measured"]["export"]["file_count"] += 1


def total_bytes(pin: Pin, commits: list[str]) -> None:
    pin["measured"]["export"]["total_bytes"] += 1


def skipped_symlinks(pin: Pin, commits: list[str]) -> None:
    pin["measured"]["export"]["skipped_symlinks"] += 1


def licence_digest(pin: Pin, commits: list[str]) -> None:
    licences = pin["measured"]["licence_sha256"]
    licences["LICENSE"] = other_digest(licences["LICENSE"])


def trap_moved_to_real(pin: Pin, commits: list[str]) -> None:
    counts = pin["measured"]["counts"]
    counts["real"] += 1
    counts["false_positive_traps"] -= 1
    counts["categories"]["hash"] = {"total": 2, "real": 2, "false": 0}


TAMPERED = [
    pytest.param(absent_commit, f"not our ref {ABSENT}", id="absent-commit"),
    pytest.param(another_commit, Mismatch.TREE.value, id="another-commit"),
    pytest.param(tree_digest, Mismatch.TREE.value, id="tree-digest"),
    pytest.param(file_count, "file count does not match: expected 6, got 5", id="file-count"),
    pytest.param(total_bytes, Mismatch.BYTES.value, id="total-bytes"),
    pytest.param(skipped_symlinks, Mismatch.SKIPPED.value, id="skipped-symlinks"),
    pytest.param(licence_digest, Mismatch.LICENCE.value, id="licence-digest"),
    pytest.param(
        trap_moved_to_real, "counts does not match: expected real=3, got real=2", id="counts"
    ),
]


@pytest.mark.parametrize(("tamper", "named"), TAMPERED)
def test_a_tampered_pin_refuses_the_fetch(
    tamper: Callable[[Pin, list[str]], None],
    named: str,
    pin: Pin,
    commits: list[str],
    run: Run,
    layout: CacheLayout,
    capsys: pytest.CaptureFixture[str],
) -> None:
    tamper(pin, commits)
    assert run("fetch", pin) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.count("\n") == 1
    assert named in captured.err
    assert not layout.record_path(SUITE, pin["commit"]).exists()
    # Neither a tree nor a staging directory.
    assert list(layout.source_dir(SUITE, pin["commit"]).iterdir()) == []


def test_a_failing_fetch_removes_the_record_of_an_earlier_one(
    pin: Pin, run: Run, layout: CacheLayout
) -> None:
    assert run("fetch", pin) == 0
    assert layout.record_path(SUITE, pin["commit"]).is_file()
    pin["measured"]["export"]["total_bytes"] += 1
    assert run("fetch", pin) == 1
    assert not layout.record_path(SUITE, pin["commit"]).exists()


def test_a_fetch_stopped_before_the_record_leaves_no_record(
    pin: Pin, run: Run, layout: CacheLayout, monkeypatch: pytest.MonkeyPatch
) -> None:
    def stop(*args: object) -> NoReturn:
        raise KeyboardInterrupt

    source_dir = layout.source_dir(SUITE, pin["commit"])
    with monkeypatch.context() as patch:
        patch.setitem(SUITES, SUITE, SuiteTools(SUITE, stop, SUITES[SUITE].adapt))
        with pytest.raises(KeyboardInterrupt):
            run("fetch", pin)
    assert list(source_dir.iterdir()) == []

    # Later still: the tree is in place, and without a record it does not count as fetched.
    with monkeypatch.context() as patch:
        patch.setattr(fetching, "write_atomic", stop)
        with pytest.raises(KeyboardInterrupt):
            run("fetch", pin)
    assert [path.name for path in source_dir.iterdir()] == ["tree"]
    assert run("count", pin) == 1
    assert run("adapt", pin) == 1


@pytest.mark.parametrize("command", ["fetch", "count", "adapt"])
def test_an_unmeasured_pin_is_refused(
    command: str, pin: Pin, run: Run, layout: CacheLayout, capsys: pytest.CaptureFixture[str]
) -> None:
    pin["measured"] = None
    assert run(command, pin) == 1
    err = capsys.readouterr().err
    assert f"crossguard-eval pin {SUITE} --commit {pin['commit']}" in err
    assert not layout.root.exists()


def test_count_prints_the_counts_of_the_cached_tree(
    pin: Pin, run: Run, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("fetch", pin) == 0
    capsys.readouterr()
    assert run("count", pin) == 0
    assert capsys.readouterr().out.splitlines() == [
        "cases: 3",
        "categories.cmdi.false: 0",
        "categories.cmdi.real: 1",
        "categories.cmdi.total: 1",
        "categories.hash.false: 1",
        "categories.hash.real: 1",
        "categories.hash.total: 2",
        "cwes: 2",
        "false_positive_traps: 1",
        f"kind: {SUITE}",
        "real: 2",
    ]


def test_count_refuses_a_cached_tree_that_changed(
    pin: Pin, run: Run, layout: CacheLayout, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("fetch", pin) == 0
    changed = layout.tree_dir(SUITE, pin["commit"]) / "testcode/BenchmarkTest00001.py"
    changed.write_bytes(changed.read_bytes().replace(b"os", b"or"))
    capsys.readouterr()
    assert run("count", pin) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert Mismatch.TREE.value in captured.err


def test_count_refuses_a_pin_with_other_counts(
    pin: Pin, commits: list[str], run: Run, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("fetch", pin) == 0
    capsys.readouterr()
    trap_moved_to_real(pin, commits)
    assert run("count", pin) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "counts does not match: expected real=3, got real=2" in captured.err


def test_count_compares_what_the_counter_finds_now(
    pin: Pin, run: Run, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The record and the pin agree, but the counter was changed since."""
    assert run("fetch", pin) == 0
    tools = SUITES[SUITE]

    def count_less(tree: Path) -> Any:
        counts = tools.count(tree)
        assert isinstance(counts, OwaspCounts)
        return counts.model_copy(update={"cwes": counts.cwes - 1})

    monkeypatch.setitem(SUITES, SUITE, SuiteTools(SUITE, count_less, tools.adapt))
    capsys.readouterr()
    assert run("count", pin) == 1
    assert "expected cwes=2, got cwes=1" in capsys.readouterr().err


def test_a_category_on_one_side_only_is_named(
    pin: Pin, run: Run, capsys: pytest.CaptureFixture[str]
) -> None:
    categories = pin["measured"]["counts"]["categories"]
    categories["other"] = categories.pop("hash")
    assert run("fetch", pin) == 1
    err = capsys.readouterr().err
    assert "expected categories.other.total=2, got categories.other.total=absent" in err
