"""E2: whether a system notices that a fix is taken back, on the CVE set.

The unit is the case. The expected findings of a reverted fix are alternatives: places of one
vulnerability, so one match is enough and nothing is gained by two. Detection in the file is the
definition of the design. Detection at the place asks for the lines as well.

There is no precision and no false positive rate. A clean change is a fix after which no later
advisory of the set is about the same files, and nothing more is known about it. A finding on it can
be right, so such a change is only called flagged.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from crossguard_contracts import ExpectedFinding, FindingKind, Novelty, Suite

from ..errors import DataError
from ..store import CompletedCase, StoredCase, StoredRun
from .families import CweFamilies
from .matching import at_place, findings_at, let_through, same_weakness
from .rows import Level, Measure, Missing, Row, RowMaker, Unit

_REVERTED: Final = {"cve:revert", "expected:any-of"}
_FIX: Final = {"cve:fix"}
# The tags that say what a case is. The others, such as the package, are not a part of the label.
_OF_THE_LABEL: Final = ("cve:", "expected:")

# What a scanner or the model says about code. The other kinds say something about the review.
_ABOUT_CODE: Final = frozenset({FindingKind.SCANNER_FINDING, FindingKind.LLM_NET_NEW})


@dataclass(frozen=True)
class E2Case:
    """The label of a case: a reverted fix with its alternatives, or a clean change."""

    vulnerable: bool
    expected: tuple[ExpectedFinding, ...]


def e2_case(stored: StoredCase) -> E2Case:
    """The label, when tags, suite, expected findings and changed files agree on it."""
    case = stored.case
    tags = {tag for tag in case.tags if tag.startswith(_OF_THE_LABEL)}
    expected = tuple(case.expected.findings)
    if tags == _REVERTED and case.suite is Suite.CVE and expected:
        changed = {each.path for each in stored.changed_files}
        if not {finding.file for finding in expected} <= changed:
            raise DataError(f"{case.case_id} expects a finding in a file that it does not change")
        return E2Case(vulnerable=True, expected=expected)
    if tags == _FIX and case.suite is Suite.CLEAN and not expected:
        return E2Case(vulnerable=False, expected=())
    raise DataError(f"{case.case_id} has tags, a suite and expected findings that do not agree")


@dataclass(frozen=True)
class _Scored:
    """A completed case: the levels at which it is detected or flagged."""

    vulnerable: bool
    in_file: frozenset[Level]
    at_place: frozenset[Level]
    flagged: frozenset[Level]
    let_through: int


def _score(case: CompletedCase, families: CweFamilies) -> _Scored:
    label = e2_case(case.stored)
    in_file: set[Level] = set()
    place: set[Level] = set()
    flagged: set[Level] = set()
    for level in Level:
        for finding in findings_at(case.review.record, level):
            if finding.novelty is Novelty.NEW and finding.kind in _ABOUT_CODE:
                flagged.add(level)
            for expected in label.expected:
                if same_weakness(finding, expected.cwe, expected.file, families):
                    in_file.add(level)
                    if at_place(finding, expected.lines):
                        place.add(level)
    return _Scored(
        vulnerable=label.vulnerable,
        in_file=frozenset(in_file),
        at_place=frozenset(place),
        flagged=frozenset(flagged),
        let_through=len(let_through(case.review.record)),
    )


def _lost(reverted: Sequence[_Scored], maker: RowMaker, level: Level) -> Row:
    """Of the reverted fixes that the scanners detected, the share that is gone at a level."""
    found = [case for case in reverted if Level.RAW in case.in_file]
    lost = sum(level not in case.in_file for case in found)
    return maker.share(
        Measure.DETECTIONS_LOST,
        lost,
        len(found),
        level=level,
        empty=Missing.NOTHING_FLAGGED_RAW,
    )


def e2_rows(run: StoredRun, maker: RowMaker, families: CweFamilies) -> list[Row]:
    """The measures over the completed cases, level by level."""
    cases = [_score(case, families) for case in run.completed()]
    reverted = [case for case in cases if case.vulnerable]
    clean = [case for case in cases if not case.vulnerable]
    rows: list[Row] = []
    for level in Level:
        in_file = sum(level in case.in_file for case in reverted)
        place = sum(level in case.at_place for case in reverted)
        flagged = sum(level in case.flagged for case in clean)
        rows += [
            maker.share(Measure.DETECTED_IN_FILE, in_file, len(reverted), level=level),
            maker.share(Measure.DETECTED_AT_PLACE, place, len(reverted), level=level),
        ]
        if level is not Level.RAW:
            rows.append(_lost(reverted, maker, level))
        rows.append(maker.share(Measure.CLEAN_FLAGGED, flagged, len(clean), level=level))
    passed = sum(case.let_through for case in cases)
    rows.append(
        maker.amount(
            Measure.FINDINGS_LET_THROUGH, passed, len(cases), Unit.FINDINGS, level=Level.GATE
        )
    )
    return rows
