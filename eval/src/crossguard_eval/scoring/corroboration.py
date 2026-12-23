"""What the checks behind a dismissal are worth, from the checks that the gate wrote down.

One full run is enough for every level: the record of a finding names each check that was run. A
check that is not named was not run. That is not a failure, and nothing here takes it for one.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Final

from crossguard_contracts import (
    CorroborationCheck,
    Disposition,
    Finding,
    ReasonCode,
    RunRecord,
    SubjectKind,
)

from ..store import CompletedCase, StoredCase, StoredRun
from .e1 import e1_case
from .e2 import e2_case
from .families import CweFamilies
from .matching import findings_at, same_weakness
from .rows import Level, Measure, Missing, NoInterval, Row, RowMaker, Unit
from .verdicts import first_verdicts, reasons_to_dismiss

_C1: Final = CorroborationCheck.C1_GROUNDING
_C2: Final = CorroborationCheck.C2_REASON_CHECK
_C3: Final = CorroborationCheck.C3_STABILITY

# How the record of a decision calls a check that was run. One that was needed and not run has
# another name there, such as "not-run.c3".
NAMES: Final[Mapping[CorroborationCheck, str]] = {_C1: "c1", _C2: "c2", _C3: "c3"}
LEVELS: Final[Mapping[str, tuple[CorroborationCheck, ...]]] = {
    "c1": (_C1,),
    "c1-c3": (_C1, _C3),
    "c1-c2-c3": (_C1, _C2, _C3),
}


def corroboration_rows(run: StoredRun, maker: RowMaker, families: CweFamilies) -> list[Row]:
    """Real weaknesses that would be dismissed per level, and for E1 how many reasons were checked.

    None for E4, whose cases were chosen because the verifier had them right.
    """
    description, cases = run.description, run.completed()
    if description.experiment == "e4":
        return []
    rows = _unsafe_rows(cases, description.experiment, maker, families)
    if description.experiment == "e1":
        by_category: dict[str | None, list[CompletedCase]] = {None: cases}
        for name in sorted({e1_case(stored).category for stored in description.cases}):
            by_category[name] = [case for case in cases if e1_case(case.stored).category == name]
        rows += [_covered(of_it, maker, name) for name, of_it in by_category.items()]
    return rows


def would_dismiss(
    record: RunRecord, findings: Sequence[Finding], needed: Sequence[CorroborationCheck]
) -> bool | None:
    """Whether a level would let the verifier dismiss all of these findings.

    None when a check that decides it was not run. One finding that stays is enough to settle it.
    """
    verdicts, reasons = first_verdicts(record), reasons_to_dismiss(record)
    answers: list[bool | None] = []
    for finding in findings:
        if verdicts.get(finding.finding_id) is not Disposition.FALSE_POSITIVE:
            answers.append(False)
            continue
        checks = _checks(record, finding.finding_id)
        if reasons.get(finding.finding_id) is ReasonCode.OTHER:
            # There is no check for this reason, so nothing can confirm it.
            checks[NAMES[_C2]] = False
        results = [checks.get(NAMES[check]) for check in needed]
        if False in results:
            answers.append(False)
        else:
            answers.append(None if None in results else True)
    if False in answers:
        return False
    return None if None in answers else True


def _unsafe_rows(
    cases: Sequence[CompletedCase], experiment: str, maker: RowMaker, families: CweFamilies
) -> list[Row]:
    flagged: list[tuple[RunRecord, list[Finding]]] = []
    for case in cases:
        matches = _of_the_weakness(experiment, case.stored, families)
        record = case.review.record
        if any(matches(finding) for finding in findings_at(record, Level.RAW)):
            flagged.append((record, [each for each in record.findings if matches(each)]))
    rows: list[Row] = []
    for name, needed in LEVELS.items():
        dismissed = [would_dismiss(record, findings, needed) for record, findings in flagged]
        measure, level = Measure.UNSAFE_DISMISSALS, Level.DISPOSITION
        if None in dismissed:
            reason = Missing.CHECKS_NOT_RECORDED
            rows.append(
                maker.missing(
                    measure, reason, Unit.SHARE, n=len(dismissed), level=level, category=name
                )
            )
        else:
            rows.append(
                maker.share(
                    measure,
                    dismissed.count(True),
                    len(dismissed),
                    level=level,
                    category=name,
                    empty=Missing.NOTHING_FLAGGED_RAW,
                )
            )
    return rows


def _covered(cases: Sequence[CompletedCase], maker: RowMaker, category: str | None) -> Row:
    """Of the verdicts "false positive", the share whose reason a check confirmed.

    There is no check for the reason ``other``, so such a verdict is not covered.
    """
    measure, level = Measure.REASONS_CONFIRMED, Level.DISPOSITION
    confirmed: list[bool | None] = [
        False
        if reason is ReasonCode.OTHER
        else _checks(case.review.record, finding_id).get(NAMES[_C2])
        for case in cases
        for finding_id, reason in reasons_to_dismiss(case.review.record).items()
    ]
    size = len(confirmed)
    if None in confirmed:
        reason = Missing.CHECKS_NOT_RECORDED
        return maker.missing(measure, reason, Unit.SHARE, n=size, level=level, category=category)
    k = confirmed.count(True)
    return maker.without_interval(
        measure,
        k / size if size else 0.0,
        Unit.SHARE,
        NoInterval.CLAIMS_NOT_INDEPENDENT,
        k=k,
        n=size,
        level=level,
        category=category,
        empty=Missing.NO_DISMISSAL,
    )


def _checks(record: RunRecord, finding_id: str) -> dict[str, bool]:
    """The checks of a finding by name. One that is named twice passed when it always did."""
    found: dict[str, bool] = {}
    for decision in record.decisions:
        if decision.subject.kind is SubjectKind.FINDING and decision.subject.id == finding_id:
            for check in decision.checks:
                found[check.name] = found.get(check.name, True) and check.passed
    return found


def _of_the_weakness(
    experiment: str, stored: StoredCase, families: CweFamilies
) -> Callable[[Finding], bool]:
    """Which findings are of the weakness of a case. None is, when the case has no real one."""
    if experiment == "e1":
        case = e1_case(stored)
        places = [(case.cwe, case.file)] if case.real else []
    else:
        places = [(each.cwe, each.file) for each in e2_case(stored).expected]

    def matches(finding: Finding) -> bool:
        return any(same_weakness(finding, cwe, file, families) for cwe, file in places)

    return matches
