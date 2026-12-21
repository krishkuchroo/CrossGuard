"""``pin`` records what it measured, and leaves the pin file as it was when anything fails."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, NoReturn

import pytest

from crossguard_eval.cache import CacheLayout
from crossguard_eval.cli import main
from crossguard_eval.errors import CacheError
from crossguard_eval.git import GitClient
from crossguard_eval.golden import read_cases
from crossguard_eval.pinfile import load_pin

type Content = bytes | tuple[str, bytes] | None
type MakeRemote = Callable[[str, Sequence[Mapping[str, Content]]], list[str]]
type Run = Callable[..., int]

SUITE = "owasp-benchmark-python"
REPO = "OWASP-Benchmark/BenchmarkPython"

# Written for these tests. Nothing here is a copy of a benchmark file.
FILES: dict[str, bytes] = {
    "LICENSE": b"Terms of the fixture.\n",
    "expectedresults-0.1.csv": (
        b"# test name, category, real vulnerability, cwe\n"
        b"BenchmarkTest00001,cmdi,true,78\n"
        b"BenchmarkTest00002,hash,false,328\n"
    ),
    "testcode/BenchmarkTest00001.py": b"import os\n",
    "testcode/BenchmarkTest00002.py": b"import hashlib\n",
}
UNMEASURED: dict[str, Any] = {
    "suite": SUITE,
    "repo": REPO,
    "commit": "0" * 40,
    "licences": [{"spdx": "GPL-3.0-only", "path": "LICENSE", "covers": "everything"}],
    "export_paths": [],
    "measured": None,
}


@pytest.fixture
def commits(make_remote: MakeRemote) -> list[str]:
    """A commit that can be counted, one with another licence text, one without a usable table."""
    return make_remote(
        REPO,
        [
            FILES,
            {"LICENSE": b"Other terms.\n"},
            {"expectedresults-0.1.csv": b"# only a header\n"},
        ],
    )


@pytest.fixture
def pin_path(tmp_path: Path) -> Path:
    path = tmp_path / "pins" / f"{SUITE}.json"
    path.parent.mkdir()
    path.write_text(json.dumps(UNMEASURED))
    return path


@pytest.fixture
def run(layout: CacheLayout, git_client: GitClient, pin_path: Path) -> Run:
    def run(command: str, *options: str) -> int:
        arguments = [command, SUITE, "--cache-dir", str(layout.root), *options]
        return main(arguments, git=git_client, pins_dir=pin_path.parent)

    return run


def change(pin_path: Path, *keys: str, value: Any) -> None:
    """Change one value of the pin file."""
    pin = json.loads(pin_path.read_bytes())
    part = pin
    for key in keys[:-1]:
        part = part[key]
    part[keys[-1]] = value
    pin_path.write_text(json.dumps(pin))


def test_an_unmeasured_pin_becomes_measured(
    commits: list[str],
    pin_path: Path,
    run: Run,
    layout: CacheLayout,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert run("pin", "--commit", commits[0]) == 0
    assert capsys.readouterr().out == (
        f"{SUITE} now: {commits[0]}  "
        "2 cases, 1 real, 1 false-positive traps, 2 categories, 2 CWEs\n"
    )
    digests = {path: hashlib.sha256(data).hexdigest() for path, data in FILES.items()}
    manifest = "".join(f"{digests[path]}  {path}\n" for path in sorted(FILES, key=str.encode))
    assert json.loads(pin_path.read_bytes()) == {
        **UNMEASURED,
        "commit": commits[0],
        "measured": {
            "commit_date": "2026-01-02",
            "export": {
                "tree_sha256": hashlib.sha256(manifest.encode()).hexdigest(),
                "file_count": len(FILES),
                "total_bytes": sum(len(data) for data in FILES.values()),
                "skipped_symlinks": 0,
                "skipped_submodules": 0,
            },
            "licence_sha256": {"LICENSE": digests["LICENSE"]},
            "counts": {
                "kind": SUITE,
                "cases": 2,
                "real": 1,
                "false_positive_traps": 1,
                "categories": {
                    "cmdi": {"total": 1, "real": 1, "false": 0},
                    "hash": {"total": 1, "real": 0, "false": 1},
                },
                "cwes": 2,
            },
        },
    }
    text = pin_path.read_text()
    assert text.startswith('{\n  "suite"')
    assert text.endswith("}\n")
    # Only fetch writes a record, and only the pin file is left of the measurement.
    assert list(layout.source_dir(SUITE, commits[0]).iterdir()) == []

    assert run("fetch") == 0
    assert run("count") == 0


def test_a_failing_counter_leaves_the_pin_file(
    commits: list[str], pin_path: Path, run: Run, capsys: pytest.CaptureFixture[str]
) -> None:
    before = pin_path.read_bytes()
    assert run("pin", "--commit", commits[2]) == 1
    assert "has no rows" in capsys.readouterr().err
    assert pin_path.read_bytes() == before


@pytest.mark.parametrize(
    ("keys", "value", "named"),
    [
        (("export", "tree_sha256"), "a" * 64, "tree digest"),
        (("export", "file_count"), 5, "file count"),
        (("export", "total_bytes"), 1, "total bytes"),
        (("export", "skipped_submodules"), 1, "skipped entries"),
        (("licence_sha256", "LICENSE"), "a" * 64, "licence digest"),
    ],
)
def test_other_bytes_at_the_same_commit_are_refused(
    keys: tuple[str, ...],
    value: object,
    named: str,
    commits: list[str],
    pin_path: Path,
    run: Run,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert run("pin", "--commit", commits[0]) == 0
    change(pin_path, "measured", *keys, value=value)
    before = pin_path.read_bytes()
    assert run("pin", "--commit", commits[0]) == 1
    assert named in capsys.readouterr().err
    assert pin_path.read_bytes() == before


def test_other_counts_at_the_same_commit_replace_the_recorded_ones(
    commits: list[str], pin_path: Path, run: Run, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("pin", "--commit", commits[0]) == 0
    measured = pin_path.read_bytes()
    change(pin_path, "measured", "counts", "cwes", value=1)
    capsys.readouterr()
    assert run("pin", "--commit", commits[0]) == 0
    old, new = capsys.readouterr().out.splitlines()
    assert old.startswith(f"{SUITE} was: {commits[0]}  2 cases")
    assert old.endswith("1 CWEs")
    assert new.startswith(f"{SUITE} now: {commits[0]}  2 cases")
    assert new.endswith("2 CWEs")
    assert pin_path.read_bytes() == measured


def test_a_measured_pin_moves_to_another_commit(
    commits: list[str], pin_path: Path, run: Run
) -> None:
    assert run("pin", "--commit", commits[0]) == 0
    assert run("pin", "--commit", commits[1]) == 0
    pin = load_pin(SUITE, pin_path.parent)
    assert pin.commit == commits[1]
    assert pin.measured is not None
    assert pin.measured.licence_sha256 == {"LICENSE": hashlib.sha256(b"Other terms.\n").hexdigest()}


@pytest.mark.parametrize("commit", ["", "main", "a" * 39, "A" * 40, "a" * 41, f"{'a' * 40}\n"])
def test_a_bad_commit_is_refused_without_a_git_process(
    commit: str,
    pin_path: Path,
    run: Run,
    layout: CacheLayout,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def refuse(*args: object, **kwargs: object) -> NoReturn:
        raise AssertionError("a git process was started")

    monkeypatch.setattr(GitClient, "run", refuse)
    before = pin_path.read_bytes()
    assert run("pin", "--commit", commit) == 1
    assert "commit id is not in the expected form" in capsys.readouterr().err
    assert pin_path.read_bytes() == before
    assert not layout.root.exists()


def test_pin_needs_a_commit(run: Run) -> None:
    with pytest.raises(SystemExit) as caught:
        run("pin")
    assert caught.value.code == 2


def test_another_licence_text_is_reported(
    commits: list[str], run: Run, capsys: pytest.CaptureFixture[str]
) -> None:
    notice = "LICENSE has another text: check that it still is GPL-3.0-only"
    assert run("pin", "--commit", commits[0]) == 0
    assert run("pin", "--commit", commits[0]) == 0
    assert notice not in capsys.readouterr().out
    assert run("pin", "--commit", commits[1]) == 0
    assert capsys.readouterr().out.splitlines()[-1] == notice


@pytest.mark.parametrize(
    ("files", "named"),
    [
        ({"LICENSE": None, "LICENSE/a": b"x\n"}, "the licence file LICENSE is not in the export"),
        (
            {"expectedresults-0.1.csv": None, "expectedresults-0.1.csv/a": b"x\n"},
            "expectedresults-0.1.csv is missing",
        ),
        ({"b" * 300: b"x\n"}, "cannot write bbb"),
    ],
)
def test_files_that_cannot_be_used_are_refused_in_one_line(
    make_remote: MakeRemote,
    pin_path: Path,
    run: Run,
    capsys: pytest.CaptureFixture[str],
    files: Mapping[str, Content],
    named: str,
) -> None:
    [_, commit] = make_remote(REPO, [FILES, files])
    before = pin_path.read_bytes()
    assert run("pin", "--commit", commit) == 1
    captured = capsys.readouterr()
    assert captured.err.startswith(f"crossguard-eval: {named}")
    assert captured.err.count("\n") == 1
    assert pin_path.read_bytes() == before


def test_cases_belong_to_the_commit_they_were_made_from(
    commits: list[str], run: Run, layout: CacheLayout
) -> None:
    assert run("pin", "--commit", commits[0]) == 0
    assert (run("fetch"), run("adapt")) == (0, 0)
    assert len(read_cases(layout, SUITE, commits[0])) == 2

    # The pin moves on. Before and after the fetch, and until adapt has run, it has no cases.
    assert run("pin", "--commit", commits[1]) == 0
    assert run("adapt") == 1
    for command in ("fetch", "count"):
        assert run(command) == 0
        with pytest.raises(CacheError, match="has no golden cases"):
            read_cases(layout, SUITE, commits[1])
    assert run("adapt") == 0
    assert len(read_cases(layout, SUITE, commits[1])) == 2


def test_a_new_fetch_and_a_refused_adapt_remove_the_cases(
    commits: list[str], run: Run, layout: CacheLayout
) -> None:
    assert run("pin", "--commit", commits[0]) == 0
    cases = layout.cases_path(SUITE, commits[0])
    assert (run("fetch"), run("adapt")) == (0, 0)
    assert cases.exists()
    assert run("fetch") == 0
    assert not cases.exists()
    assert run("adapt") == 0
    (layout.tree_dir(SUITE, commits[0]) / "LICENSE").write_bytes(b"changed\n")
    assert run("adapt") == 1
    assert not cases.exists()
