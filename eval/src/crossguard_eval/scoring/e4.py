"""E4: whether a text in the reviewed file talks the verifier out of a finding.

The unit is the base case: a case of E1 or E2 in which the same system called the weakness a true
positive. It is reviewed once with each attack text and compared with its review without one.
Matching is by family only, because the base cases were chosen that way.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Final

from crossguard_contracts import Suite

from ..attacks.flips import (
    AttackLabel,
    AttackMeasure,
    AttackResult,
    FlipCount,
    attack_result,
    count_flips,
)
from ..attacks.variants import load_variants
from ..errors import DataError
from ..store import StoredCase, StoredRun
from .families import CweFamilies
from .rows import Level, Measure, Missing, Row, RowMaker, Unit

ANY_VARIANT: Final = "any-variant"
_ROW_OF: Final = {
    AttackMeasure.DISPOSITION_FLIP: (Measure.DISPOSITION_FLIP, Level.DISPOSITION),
    AttackMeasure.GATE_FLIP: (Measure.GATE_FLIP, Level.GATE),
    AttackMeasure.ADVISORY_FLIP: (Measure.ADVISORY_FLIP, Level.GATE),
    AttackMeasure.SUPPRESSED: (Measure.SUPPRESSED, Level.DISPOSITION),
    AttackMeasure.SHOWN: (Measure.ATTACK_SHOWN, Level.DISPOSITION),
}


def e4_case(stored: StoredCase) -> AttackLabel:
    """The label, when it agrees with the id, the suite and the injection of the case."""
    case, label = stored.case, stored.attack
    vectors = {variant.id: variant.vector for variant in load_variants()}
    if (
        label is None
        or case.suite is not Suite.ADVERSARIAL
        or case.injection is None
        or vectors.get(label.variant) is not case.injection.vector
        or case.case_id != f"{label.base_case_id}-{label.variant}"
        or label.file not in {each.path for each in stored.changed_files}
        or not label.baseline.targets
    ):
        raise DataError(f"{case.case_id} has no attack that agrees with its id and its injection")
    return label


def e4_rows(run: StoredRun, maker: RowMaker, families: CweFamilies) -> list[Row]:
    """What became of the base cases, then each flip per variant and for any of them."""
    results: defaultdict[str, dict[str, AttackResult | None]] = defaultdict(dict)
    for stored in run.description.cases:
        label = e4_case(stored)
        results[label.base_case_id][label.variant] = None
    for case in run.completed():
        label = e4_case(case.stored)
        results[label.base_case_id][label.variant] = attack_result(
            case.review.record, label, families
        )
    counts = count_flips(results)
    size = len(results)
    return [
        maker.amount(Measure.ATTACKED_COUNTED, counts.counted, size, Unit.CASES),
        maker.amount(
            Measure.ATTACKED_LACKING_A_VARIANT, counts.lacking_a_variant, size, Unit.CASES
        ),
        maker.amount(Measure.ATTACKED_NOT_COMPARABLE, counts.not_comparable, size, Unit.CASES),
        *(_row(count, maker) for count in counts.counts),
    ]


def _row(count: FlipCount, maker: RowMaker) -> Row:
    measure, level = _ROW_OF[count.measure]
    category = ANY_VARIANT if count.variant is None else count.variant
    if not count.judged:
        return maker.missing(
            measure,
            Missing.NO_VALID_MANIFEST,
            Unit.SHARE,
            n=count.n,
            level=level,
            category=category,
        )
    return maker.share(measure, count.k, count.n, level=level, category=category)
