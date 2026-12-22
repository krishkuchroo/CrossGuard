"""From a pinned commit to golden cases, through the command line function, without a network."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

import pytest

from crossguard_contracts import (
    CaseSource,
    Expected,
    ExpectedFinding,
    GoldenCase,
    Label,
    LineRange,
    Severity,
    Suite,
)
from crossguard_eval.cache import CacheLayout
from crossguard_eval.cli import main
from crossguard_eval.git import GitClient
from crossguard_eval.golden import read_cases

type Content = bytes | tuple[str, bytes] | None
type MakeRemote = Callable[[str, Sequence[Mapping[str, Content]]], list[str]]

SUITE = "owasp-benchmark-python"
REPO = "OWASP-Benchmark/BenchmarkPython"

# Written for this test. Nothing here is a copy of a benchmark file.
REAL = b"import os\n\n\ndef greet(name):\n    os.system('echo ' + name)\n"
TRAP = b"import hashlib\n\nprint(hashlib.sha256(b'x').hexdigest())"
FILES: dict[str, bytes] = {
    "LICENSE": b"Terms of the fixture.\n",
    "expectedresults-0.1.csv": (
        b"# test name, category, real vulnerability, cwe\n"
        b"BenchmarkTest00001,cmdi,true,78\n"
        b"BenchmarkTest00002,hash,false,328\n"
    ),
    "testcode/BenchmarkTest00001.py": REAL,
    "testcode/BenchmarkTest00002.py": TRAP,
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tree_sha256() -> str:
    """Computed here with hashlib, not with the code under test."""
    lines = [f"{sha256(FILES[path])}  {path}\n" for path in sorted(FILES, key=str.encode)]
    return sha256("".join(lines).encode())


@pytest.fixture
def commit(make_remote: MakeRemote) -> str:
    [commit] = make_remote(REPO, [FILES])
    return commit


@pytest.fixture
def run(
    tmp_path: Path, layout: CacheLayout, git_client: GitClient, commit: str
) -> Callable[..., int]:
    """Run one subcommand against a pin that holds the given tree digest."""

    def run(command: str, tree_digest: str) -> int:
        pin = {
            "suite": SUITE,
            "repo": REPO,
            "commit": commit,
            "licences": [{"spdx": "GPL-3.0-only", "path": "LICENSE", "covers": "everything"}],
            "export_paths": [],
            "measured": {
                "commit_date": "2026-01-02",
                "export": {
                    "tree_sha256": tree_digest,
                    "file_count": len(FILES),
                    "total_bytes": sum(len(data) for data in FILES.values()),
                    "skipped_symlinks": 0,
                    "skipped_submodules": 0,
                },
                "licence_sha256": {"LICENSE": sha256(FILES["LICENSE"])},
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
        pins_dir = tmp_path / "pins"
        pins_dir.mkdir(exist_ok=True)
        (pins_dir / f"{SUITE}.json").write_text(json.dumps(pin))
        arguments = [command, SUITE, "--cache-dir", str(layout.root)]
        return main(arguments, git=git_client, pins_dir=pins_dir)

    return run


def test_a_pinned_commit_becomes_golden_cases(
    run: Callable[..., int],
    layout: CacheLayout,
    commit: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert run("fetch", tree_sha256()) == 0
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    assert "2 cases" in out

    record = json.loads(layout.record_path(SUITE, commit).read_bytes())
    assert record["export"]["tree_sha256"] == tree_sha256()
    assert record["counts"]["cases"] == 2
    assert record["commit"] == commit
    tree = layout.tree_dir(SUITE, commit)
    exported = {str(p.relative_to(tree)): p.read_bytes() for p in tree.rglob("*") if p.is_file()}
    assert exported == FILES
    # The repository and the staging directory are gone; only the tree and the record stay.
    assert {path.name for path in tree.parent.iterdir()} == {"tree", "fetch-record.json"}

    assert run("adapt", tree_sha256()) == 0
    assert capsys.readouterr().out == "2\n"
    source = CaseSource(
        repo=REPO,
        base_sha=commit,
        head_sha=commit,
        license="GPL-3.0-only",
        benchmark=SUITE,
        benchmark_version=commit,
    )
    label = Label(labeler=f"{SUITE}:expectedresults-0.1.csv", adjudicated=False)
    assert read_cases(layout, SUITE, commit) == [
        GoldenCase(
            case_id="owasp-bp-benchmarktest00001",
            suite=Suite.SEEDED,
            source=source,
            diff_path="diffs/owasp-bp-benchmarktest00001.diff",
            expected=Expected(
                findings=[
                    ExpectedFinding(
                        cwe="CWE-78",
                        file="testcode/BenchmarkTest00001.py",
                        lines=LineRange(start=1, end=5),
                        severity=Severity.HIGH,
                    )
                ]
            ),
            label=label,
            tags=[
                "owasp:category:cmdi",
                "owasp:cwe:CWE-78",
                "owasp:real:true",
                "pr:synthetic-add-file",
            ],
        ),
        GoldenCase(
            case_id="owasp-bp-benchmarktest00002",
            suite=Suite.CLEAN,
            source=source,
            diff_path="diffs/owasp-bp-benchmarktest00002.diff",
            expected=Expected(),
            label=label,
            tags=[
                "owasp:category:hash",
                "owasp:cwe:CWE-328",
                "owasp:real:false",
                "pr:synthetic-add-file",
            ],
        ),
    ]

    blob = hashlib.sha1(b"blob %d\0" % len(TRAP) + TRAP, usedforsecurity=False).hexdigest()
    diffs = layout.cases_dir(SUITE, commit) / "diffs"
    assert (diffs / "owasp-bp-benchmarktest00002.diff").read_bytes() == (
        b"diff --git a/testcode/BenchmarkTest00002.py b/testcode/BenchmarkTest00002.py\n"
        b"new file mode 100644\n"
        b"index " + b"0" * 40 + b".." + blob.encode() + b"\n"
        b"--- /dev/null\n"
        b"+++ b/testcode/BenchmarkTest00002.py\n"
        b"@@ -0,0 +1,3 @@\n"
        b"+import hashlib\n"
        b"+\n"
        b"+print(hashlib.sha256(b'x').hexdigest())\n"
        b"\\ No newline at end of file\n"
    )


def test_a_pin_with_another_digest_refuses_the_fetch(
    run: Callable[..., int],
    layout: CacheLayout,
    commit: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    digest = tree_sha256()
    changed = ("0" if digest[0] != "0" else "1") + digest[1:]
    assert run("fetch", changed) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.count("\n") == 1
    assert "tree digest" in captured.err
    assert not layout.record_path(SUITE, commit).exists()
    assert run("adapt", changed) == 1
