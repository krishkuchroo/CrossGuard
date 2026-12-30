"""Two golden cases per advisory of the CVE lock: the fix taken back, and the fix itself.

The parent of the fix has the vulnerability. A pull request that takes the fix back therefore is
the vulnerable one, and the fix is a clean one that touches the same code. The labels follow from
the fix commit and the advisory's CWE ids alone.

A fix gives no clean case when another fix of the lock changed one of its files later.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from crossguard_contracts import (
    CaseSource,
    Expected,
    ExpectedFinding,
    GoldenCase,
    Label,
    LineRange,
    Suite,
)

from ..cache import remove_dir
from ..errors import DataError
from ..fetching import EvalContext
from ..golden import AdaptedCase, expected_severity, write_cases
from ..untrusted import shown
from .changes import FetchedFix, fixes_with_a_later_one, is_modification, python_sources
from .fetching import naming, open_cve, open_fixes
from .lock import CVE, CveEntry, CveSuite, SelectionCriteria, load_lock

BENCHMARK: Final = "github-advisory-database"

# A missing count is 1. After the numbers git may repeat a line of the file.
_HUNK: Final = re.compile(
    rb"@@ -([0-9]{1,10})(?:,([0-9]{1,10}))? \+([0-9]{1,10})(?:,([0-9]{1,10}))? @@(?: .*)?"
)


@dataclass(frozen=True)
class Hunk:
    """The numbers of one hunk header. A count of 0 has the line before the hunk as its start."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int


def parse_hunks(diff: bytes) -> list[Hunk]:
    """The hunks of a unified diff, in its order.

    A line of a file always has a prefix in a diff, so only a header can start with ``@@``.
    """
    hunks: list[Hunk] = []
    for line in diff.split(b"\n"):
        if not line.startswith(b"@@"):
            continue
        match = _HUNK.fullmatch(line)
        if match is None:
            raise DataError(f"git wrote a hunk header in an unknown form: {shown(line)}")
        old_start, old_count, new_start, new_count = match.groups(default=b"1")
        hunks.append(Hunk(int(old_start), int(old_count), int(new_start), int(new_count)))
    return hunks


def parent_lines(hunk: Hunk) -> LineRange:
    """The lines a hunk replaces in the parent, or the line after which it only inserts."""
    if hunk.old_count == 0:
        line = max(hunk.old_start, 1)
        return LineRange(start=line, end=line)
    return LineRange(start=hunk.old_start, end=hunk.old_start + hunk.old_count - 1)


def _findings(fix: FetchedFix, criteria: SelectionCriteria) -> list[ExpectedFinding]:
    """One per CWE id, Python source file that the fix modified, and hunk in that file."""
    entry = fix.entry
    paths = sorted(
        change.path for change in python_sources(fix.changes, criteria) if is_modification(change)
    )
    places = [
        (path, parent_lines(hunk))
        for path in paths
        for hunk in parse_hunks(
            fix.repository.diff(entry.parent_sha, entry.fix_sha, [path], context=0)
        )
    ]
    if not places:
        raise DataError("the fix gives no expected finding")
    return [
        ExpectedFinding(
            cwe=cwe, file=path, lines=lines, severity=expected_severity(cwe, entry.severity)
        )
        for cwe in sorted(entry.cwe_ids, key=lambda cwe: int(cwe.removeprefix("CWE-")))
        for path, lines in places
    ]


def _case(
    entry: CveEntry, database_commit: str, *, findings: Sequence[ExpectedFinding] | None
) -> GoldenCase:
    """The case of the reverted fix with its findings, or with None the case of the fix."""
    if findings is None:
        kind, suite, tags = "fix", Suite.CLEAN, ["cve:fix"]
        base, head = entry.parent_sha, entry.fix_sha
    else:
        # The findings are places of one vulnerability. To report one of them is enough.
        kind, suite, tags = "revert", Suite.CVE, ["cve:revert", "expected:any-of"]
        base, head = entry.fix_sha, entry.parent_sha
    case_id = f"{entry.cve_id.lower()}-{kind}"
    return GoldenCase(
        case_id=case_id,
        suite=suite,
        source=CaseSource(
            repo=entry.repo,
            base_sha=base,
            head_sha=head,
            fix_sha=entry.fix_sha,
            cve_id=entry.cve_id,
            ghsa_id=entry.ghsa_id,
            # An advisory does not state the licence of the project, and nothing here collects it.
            license=None,
            published_date=entry.published,
            benchmark=BENCHMARK,
            benchmark_version=database_commit,
        ),
        diff_path=f"diffs/{case_id}.diff",
        expected=Expected(findings=list(findings or [])),
        label=Label(labeler=BENCHMARK, adjudicated=False),
        tags=[*tags, f"package:{entry.package}"],
    )


@dataclass(frozen=True)
class CveCase:
    """A golden case, the fix that it is made of, and whether it takes that fix back."""

    adapted: AdaptedCase
    fix: FetchedFix
    reverted: bool


def golden_cases(ctx: EvalContext, suite: CveSuite = CVE) -> tuple[str, list[CveCase]]:
    """The commit of the database and the cases of the fetched set.

    What is stored is compared with the lock first. Uses no network and writes nothing.
    """
    lock, selection, _ = open_cve(ctx, suite)
    fixes = open_fixes(ctx, selection, suite)
    not_clean = fixes_with_a_later_one(fixes, lock.criteria)
    made: list[CveCase] = []
    for fix in fixes:
        entry, repository = fix.entry, fix.repository
        with naming(entry.ghsa_id):
            findings = _findings(fix, lock.criteria)
            cases = [_case(entry, lock.commit, findings=findings)]
            if entry.ghsa_id not in not_clean:
                cases.append(_case(entry, lock.commit, findings=None))
            for case in cases:
                # The diff is material for the case. Nothing is verified with its text.
                diff = repository.diff(case.source.base_sha, case.source.head_sha)
                reverted = case.source.base_sha == entry.fix_sha
                made.append(CveCase(AdaptedCase(case, diff), fix, reverted))
    return lock.commit, made


def adapt_cve(ctx: EvalContext, suite: CveSuite = CVE) -> int:
    """Write the cases of the fetched set to the cache; gives their number. Uses no network."""
    # Before the checks, so that a refusal leaves no cases that look current.
    remove_dir(ctx.layout.cases_dir(suite, load_lock(ctx.pins_dir, suite).commit))
    commit, made = golden_cases(ctx, suite)
    return write_cases(ctx.layout, suite, commit, (each.adapted for each in made))
