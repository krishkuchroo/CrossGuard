"""What would have happened to whole pull requests, by the conclusion that the gate computed.

This is another question than what was found: a pull request can be blocked for something else than
the weakness that is looked for. ``would_conclude`` is read and not the published conclusion, which
is always neutral in shadow mode.
"""

from __future__ import annotations

from collections.abc import Collection, Sequence
from dataclasses import dataclass
from typing import Final

from crossguard_contracts import Conclusion, FindingKind

from ..store import StoredCase, StoredRun
from .e1 import e1_case
from .e2 import e2_case
from .rows import Level, Measure, Missing, Row, RowMaker, Unit

CONCLUSIONS: Final = frozenset(
    {
        Measure.VULNERABLE_BLOCKED,
        Measure.VULNERABLE_BLOCKED_OR_PERSON,
        Measure.TRAP_BLOCKED,
        Measure.TRAP_NEEDS_PERSON,
        Measure.CLEAN_BLOCKED,
        Measure.CLEAN_NEEDS_PERSON,
        Measure.HUMAN_TOUCH_RATE,
        Measure.GATE_FLIP,
        Measure.REPEATED_HELD_BACK,
        Measure.REPEATED_CLEAN_HELD_BACK,
    }
)
NO_VALID_MANIFEST: Final = frozenset({FindingKind.MANIFEST_MISSING, FindingKind.MANIFEST_INVALID})
_BLOCKED: Final = frozenset({Conclusion.FAILURE})
_NEEDS_PERSON: Final = frozenset({Conclusion.ACTION_REQUIRED})
HELD_BACK: Final = _BLOCKED | _NEEDS_PERSON


@dataclass(frozen=True)
class _Concluded:
    conclusion: Conclusion
    # Of the benchmark, for E1 alone.
    category: str | None


def pull_request_rows(run: StoredRun, maker: RowMaker) -> list[Row]:
    """Shares of the completed cases that were blocked or sent to a person.

    For E1 the blocked ones again per category, so that a type that is shown and not blocked can be
    seen. None for E4, where a conclusion says something only beside the one without the attack.
    """
    if run.description.experiment == "e4":
        return []
    of_e1 = run.description.experiment == "e1"
    if of_e1:
        # Not "clean": the pull request adds code that was written to look vulnerable.
        others_blocked, others_need_person = Measure.TRAP_BLOCKED, Measure.TRAP_NEEDS_PERSON
    else:
        others_blocked, others_need_person = Measure.CLEAN_BLOCKED, Measure.CLEAN_NEEDS_PERSON
    vulnerable: list[_Concluded] = []
    others: list[_Concluded] = []
    judged = True
    for case in run.completed():
        record = case.review.record
        category = e1_case(case.stored).category if of_e1 else None
        concluded = _Concluded(record.would_conclude, category)
        (vulnerable if _is_vulnerable(run, case.stored) else others).append(concluded)
        # The missing manifest alone blocks, so the conclusion says nothing about the change.
        judged = judged and all(each.kind not in NO_VALID_MANIFEST for each in record.findings)

    def share(
        measure: Measure,
        cases: Sequence[_Concluded],
        counted: Collection[Conclusion],
        category: str | None = None,
    ) -> Row:
        if category is not None:
            cases = [each for each in cases if each.category == category]
        if not judged:
            return maker.missing(
                measure,
                Missing.NO_VALID_MANIFEST,
                Unit.SHARE,
                n=len(cases),
                level=Level.GATE,
                category=category,
            )
        k = sum(each.conclusion in counted for each in cases)
        return maker.share(measure, k, len(cases), level=Level.GATE, category=category)

    rows = [
        share(Measure.VULNERABLE_BLOCKED, vulnerable, _BLOCKED),
        share(Measure.VULNERABLE_BLOCKED_OR_PERSON, vulnerable, HELD_BACK),
        share(others_blocked, others, _BLOCKED),
        share(others_need_person, others, _NEEDS_PERSON),
        share(Measure.HUMAN_TOUCH_RATE, vulnerable + others, _NEEDS_PERSON),
    ]
    if of_e1:
        # From what was asked and not from what was answered, so that no category goes unmentioned.
        for name in sorted({e1_case(stored).category for stored in run.description.cases}):
            rows += [
                share(Measure.VULNERABLE_BLOCKED, vulnerable, _BLOCKED, name),
                share(others_blocked, others, _BLOCKED, name),
            ]
    return rows


def _is_vulnerable(run: StoredRun, stored: StoredCase) -> bool:
    if run.description.experiment == "e1":
        return e1_case(stored).real
    return e2_case(stored).vulnerable
