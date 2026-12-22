"""BenchmarkPython: what the counter counts and refuses, and what the adapter makes of a test."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

import pytest

from crossguard_contracts import ExpectedFinding, GoldenCase, LineRange, Severity, Suite
from crossguard_eval.cache import CacheLayout
from crossguard_eval.errors import DataError
from crossguard_eval.golden import AdaptedCase, write_cases
from crossguard_eval.pinfile import CategoryCount, LicenceRef, OwaspCounts, SuitePin
from crossguard_eval.suites.owasp import SUITE, TABLE, adapt, count

HEADER = "# test name, category, real vulnerability, cwe"
COMMIT = "a" * 40
PIN = SuitePin(
    suite=SUITE,
    repo="some-owner/some-name",
    commit=COMMIT,
    licences=[LicenceRef(spdx="GPL-3.0-only", path="LICENSE", covers="everything")],
    export_paths=[],
    measured=None,
)

# Not in the order of the names, and one category with two CWEs.
ROWS = (
    "BenchmarkTest00003,hash,true,328",
    "BenchmarkTest00001,sqli,true,89",
    "BenchmarkTest00002,sqli,false,89",
    "BenchmarkTest00004,hash,false,327",
    "BenchmarkTest00005,hash,false,328",
)
# Written for these tests. Nothing here is a copy of a benchmark file.
CONTENT = {
    "BenchmarkTest00001": b"import sqlite3\r\nquery = 'select ' + name\r\n",
    "BenchmarkTest00002": b"import sqlite3\n",
    "BenchmarkTest00003": b"import hashlib\n\nprint(hashlib.md5(b'x'))",
    "BenchmarkTest00004": b"\xff is not UTF-8, and this is not Python: (\n",
    "BenchmarkTest00005": b"import hashlib\n",
}


def make_tree(root: Path, rows: tuple[str, ...], content: Mapping[str, bytes]) -> Path:
    (root / "testcode").mkdir(parents=True)
    (root / TABLE).write_text("\n".join((HEADER, *rows)) + "\n", newline="")
    for name, data in content.items():
        (root / "testcode" / f"{name}.py").write_bytes(data)
    return root


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    return make_tree(tmp_path / "tree", ROWS, CONTENT)


def test_the_counts(tree: Path) -> None:
    (tree / "testcode" / "__init__.py").write_bytes(b"")
    assert count(tree) == OwaspCounts(
        kind=SUITE,
        cases=5,
        real=2,
        false_positive_traps=3,
        categories={
            "hash": CategoryCount(total=3, real=1, false=2),
            "sqli": CategoryCount(total=2, real=1, false=1),
        },
        cwes=3,
    )


@pytest.mark.parametrize(
    ("row", "named"),
    [
        ("BenchmarkTest00006,sqli,true,89", "differ in 1 name"),
        (ROWS[1], "BenchmarkTest00001 is listed twice"),
        ("../x,sqli,true,89", "test name"),
        ("benchmarktest00006,sqli,true,89", "test name"),
        ("BenchmarkTest00006,../x,true,89", "category"),
        ("BenchmarkTest00006,sqli,yes,89", "real vulnerability"),
        ("BenchmarkTest00006,sqli,true,CWE-89", "cwe"),
        ("BenchmarkTest00006,sqli,true,0", "cwe"),
        ("BenchmarkTest00006,sqli,true,\u0668\u0669", "cwe"),
        ("BenchmarkTest00006,sqli,true", "has 3 fields"),
        ("BenchmarkTest00006,sqli,true,89,x", "has 5 fields"),
        ("BenchmarkTest00006,sqli,true,89\r", "cwe"),
        ("", "has 1 fields"),
    ],
)
def test_a_row_in_another_form_is_refused(row: str, named: str, tmp_path: Path) -> None:
    tree = make_tree(tmp_path / "tree", (*ROWS, row), CONTENT)
    with pytest.raises(DataError, match=named):
        count(tree)
    with pytest.raises(DataError, match=named):
        list(adapt(tree, PIN))


@pytest.mark.parametrize("name", ["BenchmarkTest00006", "BenchmarkTest6", "BenchmarkTestX"])
def test_a_test_file_without_a_row_is_refused(name: str, tree: Path) -> None:
    (tree / "testcode" / f"{name}.py").write_bytes(b"x = 1\n")
    with pytest.raises(DataError, match=f"differ in 1 name.*{name}"):
        count(tree)


def test_a_directory_is_not_a_test_file(tree: Path) -> None:
    path = tree / "testcode" / "BenchmarkTest00001.py"
    path.unlink()
    path.mkdir()
    with pytest.raises(DataError, match="differ in 1 name"):
        count(tree)


def test_a_table_without_rows_is_refused(tmp_path: Path) -> None:
    with pytest.raises(DataError, match="has no rows"):
        count(make_tree(tmp_path / "tree", (), {}))


@pytest.mark.parametrize("data", [b"", b"BenchmarkTest00001,sqli,true,89\n", b"# \xff\n"])
def test_a_table_in_another_form_is_refused(data: bytes, tree: Path) -> None:
    (tree / TABLE).write_bytes(data)
    with pytest.raises(DataError, match=TABLE):
        count(tree)


def test_a_missing_table_is_refused(tree: Path) -> None:
    (tree / TABLE).unlink()
    with pytest.raises(DataError, match="is missing"):
        count(tree)


def cases_by_name(tree: Path) -> dict[str, AdaptedCase]:
    return {item.case.case_id.removeprefix("owasp-bp-"): item for item in adapt(tree, PIN)}


def test_a_real_case_has_one_finding_over_the_whole_file(tree: Path) -> None:
    cases = cases_by_name(tree)
    case = cases["benchmarktest00001"].case
    assert case.suite is Suite.SEEDED
    # A carriage return before the line feed belongs to the line.
    assert case.expected.findings == [
        ExpectedFinding(
            cwe="CWE-89",
            file="testcode/BenchmarkTest00001.py",
            lines=LineRange(start=1, end=2),
            severity=Severity.HIGH,
        )
    ]
    # No rule for this CWE and no line feed at the end.
    [finding] = cases["benchmarktest00003"].case.expected.findings
    assert finding.severity is Severity.MEDIUM
    assert finding.lines == LineRange(start=1, end=3)


def test_a_trap_has_no_finding_and_its_cwe_in_a_tag(tree: Path) -> None:
    case = cases_by_name(tree)["benchmarktest00004"].case
    assert case.suite is Suite.CLEAN
    assert case.expected.findings == []
    assert case.tags == [
        "owasp:category:hash",
        "owasp:cwe:CWE-327",
        "owasp:real:false",
        "pr:synthetic-add-file",
    ]


def test_what_every_case_says(tree: Path) -> None:
    cases = [item.case for item in adapt(tree, PIN)]
    assert len(cases) == len(ROWS)
    for case in cases:
        assert GoldenCase.model_validate_json(case.model_dump_json()) == case
        assert case.case_id == case.case_id.lower()
        assert case.diff_path == f"diffs/{case.case_id}.diff"
        source = case.source
        assert (source.base_sha, source.head_sha, source.benchmark_version) == (COMMIT,) * 3
        assert source.repo == PIN.repo
        assert source.license == "GPL-3.0-only"
        assert source.benchmark == SUITE
        assert "pr:synthetic-add-file" in case.tags
        assert case.label.labeler == "owasp-benchmark-python:expectedresults-0.1.csv"
        assert case.label.adjudicated is False
        assert case.expected.conclusion is None
        assert case.manifest_path is None


def test_two_runs_write_the_same_bytes_in_the_order_of_the_ids(
    tree: Path, layout: CacheLayout, tmp_path: Path
) -> None:
    second = CacheLayout(tmp_path / "second")
    for each in (layout, second):
        assert write_cases(each, SUITE, PIN.commit, adapt(tree, PIN)) == len(ROWS)
    data = layout.cases_path(SUITE, PIN.commit).read_bytes()
    assert data == second.cases_path(SUITE, PIN.commit).read_bytes()
    ids = [GoldenCase.model_validate_json(line).case_id for line in data.splitlines()]
    assert ids == [f"owasp-bp-benchmarktest0000{number}" for number in range(1, 6)]


def test_an_empty_test_file_is_refused(tree: Path) -> None:
    (tree / "testcode" / "BenchmarkTest00001.py").write_bytes(b"")
    with pytest.raises(DataError, match=r"BenchmarkTest00001\.py is empty"):
        list(adapt(tree, PIN))
