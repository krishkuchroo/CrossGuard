"""OWASP BenchmarkPython: one test file per case, labelled in one table of expected results."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from crossguard_contracts import (
    CaseSource,
    Expected,
    ExpectedFinding,
    GoldenCase,
    Label,
    LineRange,
    Suite,
)

from ..errors import DataError
from ..golden import AdaptedCase, expected_severity, line_count, new_file_diff
from ..pinfile import CategoryCount, OwaspCounts, SuitePin
from ..untrusted import checked, shown

SUITE: Final[Literal["owasp-benchmark-python"]] = "owasp-benchmark-python"
TABLE: Final = "expectedresults-0.1.csv"
TEST_DIR: Final = "testcode"

_NAME: Final = re.compile(r"BenchmarkTest[0-9]{5}")
_CATEGORY: Final = re.compile(r"[a-z]+")
_TRUTH: Final = re.compile(r"true|false")
_CWE: Final = re.compile(r"[1-9][0-9]{0,5}")


@dataclass(frozen=True)
class _Row:
    name: str
    category: str
    real: bool
    cwe: str


def _read_table(tree: Path) -> list[_Row]:
    """The rows of the table. Every test file has one row and every row one test file."""
    try:
        text = (tree / TABLE).read_bytes().decode("utf-8")
    except (FileNotFoundError, IsADirectoryError):
        raise DataError(f"{TABLE} is missing") from None
    except UnicodeDecodeError:
        raise DataError(f"{TABLE} is not UTF-8") from None
    header, *lines = text.removesuffix("\n").split("\n")
    if not header.startswith("#"):
        raise DataError(f"{TABLE} does not start with a header line")
    if not lines:
        raise DataError(f"{TABLE} has no rows")

    rows: dict[str, _Row] = {}
    for number, line in enumerate(lines, start=2):
        where = f"{TABLE} line {number}"
        fields = line.split(",")
        if len(fields) != 4:
            raise DataError(f"{where} has {len(fields)} fields instead of 4")
        name = checked(_NAME, fields[0], f"{where}: test name")
        if name in rows:
            raise DataError(f"{where}: {name} is listed twice")
        rows[name] = _Row(
            name=name,
            category=checked(_CATEGORY, fields[1], f"{where}: category"),
            real=checked(_TRUTH, fields[2], f"{where}: real vulnerability") == "true",
            cwe="CWE-" + checked(_CWE, fields[3], f"{where}: cwe"),
        )
    tests = (tree / TEST_DIR).glob("BenchmarkTest*.py")
    files = {path.stem for path in tests if path.is_file()}
    unmatched = sorted(files ^ rows.keys())
    if unmatched:
        raise DataError(
            f"{TABLE} and {TEST_DIR}/ differ in {len(unmatched)} name(s), "
            f"first {shown(unmatched[0])}"
        )
    return list(rows.values())


def count(tree: Path) -> OwaspCounts:
    """Count the cases from the table."""
    rows = _read_table(tree)
    totals = Counter(row.category for row in rows)
    reals = Counter(row.category for row in rows if row.real)
    return OwaspCounts(
        kind=SUITE,
        cases=len(rows),
        real=reals.total(),
        false_positive_traps=len(rows) - reals.total(),
        categories={
            name: CategoryCount(total=totals[name], real=reals[name], false=total - reals[name])
            for name, total in sorted(totals.items())
        },
        cwes=len({row.cwe for row in rows}),
    )


def adapt(tree: Path, pin: SuitePin) -> Iterator[AdaptedCase]:
    """One case per test: a pull request that adds the test file to the pinned commit.

    That pull request does not exist, so both commit ids are the pinned one and a tag says so.
    """
    for row in _read_table(tree):
        path = f"{TEST_DIR}/{row.name}.py"
        content = (tree / path).read_bytes()
        lines = line_count(content)
        if lines == 0:
            raise DataError(f"{path} is empty")
        # The table labels a file and not a line, so the expected range is the whole file.
        finding = ExpectedFinding(
            cwe=row.cwe,
            file=path,
            lines=LineRange(start=1, end=lines),
            severity=expected_severity(row.cwe),
        )
        case_id = f"owasp-bp-{row.name.lower()}"
        case = GoldenCase(
            case_id=case_id,
            suite=Suite.SEEDED if row.real else Suite.CLEAN,
            source=CaseSource(
                repo=pin.repo,
                base_sha=pin.commit,
                head_sha=pin.commit,
                license=pin.licences[0].spdx,
                benchmark=SUITE,
                benchmark_version=pin.commit,
            ),
            diff_path=f"diffs/{case_id}.diff",
            expected=Expected(findings=[finding] if row.real else []),
            label=Label(labeler=f"{SUITE}:{TABLE}", adjudicated=False),
            tags=[
                f"owasp:category:{row.category}",
                f"owasp:cwe:{row.cwe}",
                f"owasp:real:{'true' if row.real else 'false'}",
                "pr:synthetic-add-file",
            ],
        )
        yield AdaptedCase(case, new_file_diff(path, content))
