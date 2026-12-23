"""The other numbers of a run: analysis, dropped claims, files left out, time and cost."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Sequence
from math import fsum
from statistics import median
from typing import Final

from crossguard_contracts import AnalysisNotObtainedReason, Disposition, FindingKind, RunRecord

from ..store import CompletedCase, StoredRun
from ..system import StageUsage
from .families import CweFamilies
from .net_new import net_new_findings
from .rows import Level, Measure, Missing, NoInterval, Row, RowMaker, Unit
from .verdicts import first_calls

_UNANALYSED: Final = frozenset({FindingKind.FILE_NOT_ANALYSED, FindingKind.UNSCANNABLE_CONTENT})
_CLAIMS: Final = frozenset({Disposition.TRUE_POSITIVE, Disposition.FALSE_POSITIVE})
_OF_A_STAGE: Final = (
    (Measure.MODEL_CALLS, Unit.CALLS),
    (Measure.INPUT_TOKENS, Unit.TOKENS),
    (Measure.OUTPUT_TOKENS, Unit.TOKENS),
    (Measure.API_EQUIVALENT_USD, Unit.USD),
    (Measure.STAGE_SECONDS, Unit.SECONDS),
)


def other_rows(run: StoredRun, maker: RowMaker, families: CweFamilies) -> list[Row]:
    """What needs a model step first, then what every system has."""
    cases = run.completed()
    records = [case.review.record for case in cases]
    obtained = sum(record.analysis_obtained for record in records)
    not_called_for = sum(
        record.analysis_not_obtained_reason is AnalysisNotObtainedReason.NOT_CALLED_FOR
        for record in records
    )
    net_new = sum(len(net_new_findings(record, families)) for record in records)
    unanalysed = sum(
        any(finding.kind in _UNANALYSED for finding in record.findings) for record in records
    )
    again = sum(number > 1 for number in run.attempts.values())
    seconds = [case.seconds for case in cases]
    size, model = len(cases), Level.DISPOSITION
    return [
        maker.share(Measure.ANALYSIS_OBTAINED, obtained, size, level=model),
        maker.share(Measure.ANALYSIS_NOT_CALLED_FOR, not_called_for, size, level=model),
        maker.amount(Measure.NET_NEW_FINDINGS, net_new, size, Unit.FINDINGS, level=model),
        _dropped_claims(records, maker),
        maker.share(Measure.CASES_WITH_UNANALYSED_FILE, unanalysed, size),
        maker.progress(Measure.CASES_STARTED_AGAIN, again, len(run.description.cases)),
        # Without a completed case both rows are missing, whatever number is given here.
        maker.amount(Measure.SECONDS_MEDIAN, median(seconds or [0.0]), size, Unit.SECONDS),
        maker.amount(Measure.SECONDS_LONGEST, max(seconds, default=0.0), size, Unit.SECONDS),
        *_stage_rows(cases, maker),
    ]


def _claims(record: RunRecord) -> int:
    """What the model claimed about code. That a person has to look is no claim.

    A call that asks the same once more checks a claim and makes no other one. The grounding check
    does not look at it either.
    """
    return sum(
        len(envelope.verdict.net_new_findings)
        + sum(verdict.disposition in _CLAIMS for verdict in envelope.verdict.verdicts)
        for envelope in first_calls(record)
    )


def _dropped_claims(records: Sequence[RunRecord], maker: RowMaker) -> Row:
    """The share of the claims that the grounding check dropped.

    The envelopes are read as holding every claim, the dropped ones too. A record with more dropped
    claims than claims says otherwise. Then every n is too small, and a sum over the records could
    hide it, so each is compared before anything is added up.
    """
    measure, level = Measure.UNGROUNDED_CLAIMS, Level.DISPOSITION
    if not records:
        return maker.missing(measure, Missing.NO_SUCH_CASE, Unit.SHARE, n=0, level=level)
    if any(record.ungrounded_count > _claims(record) for record in records):
        return maker.missing(measure, Missing.CLAIMS_DO_NOT_ADD_UP, Unit.SHARE, level=level)
    dropped = sum(record.ungrounded_count for record in records)
    claims = sum(_claims(record) for record in records)
    return maker.without_interval(
        measure,
        dropped / claims if claims else 0.0,
        Unit.SHARE,
        NoInterval.CLAIMS_NOT_INDEPENDENT,
        k=dropped,
        n=claims,
        level=level,
        empty=Missing.NO_CLAIM,
    )


def _stage_rows(cases: Sequence[CompletedCase], maker: RowMaker) -> list[Row]:
    """Sums per stage, over the completed cases in which the system reports the stage."""
    stages: defaultdict[str, list[StageUsage]] = defaultdict(list)
    for case in cases:
        for usage in case.review.usage:
            stages[usage.stage].append(usage)
    if not stages:
        reason = Missing.NOT_STATED if cases else Missing.NO_SUCH_CASE
        return [maker.missing(measure, reason, unit, n=len(cases)) for measure, unit in _OF_A_STAGE]
    rows: list[Row] = []
    for stage, used in sorted(stages.items()):
        totals = (
            _total([each.calls for each in used], sum),
            _total([each.input_tokens for each in used], sum),
            _total([each.output_tokens for each in used], sum),
            _total([each.api_equivalent_usd for each in used], fsum),
            _total([each.seconds for each in used], fsum),
        )
        for (measure, unit), total in zip(_OF_A_STAGE, totals, strict=True):
            if total is None:
                reason = Missing.NOT_STATED
                rows.append(maker.missing(measure, reason, unit, n=len(used), stage=stage))
            else:
                rows.append(maker.amount(measure, total, len(used), unit, stage=stage))
    return rows


def _total[T: (int, float)](
    values: Sequence[T | None], add: Callable[[Sequence[T]], T]
) -> T | None:
    """The sum, or None when a value is not stated: a sum of the others would be too small."""
    stated = [value for value in values if value is not None]
    return add(stated) if len(stated) == len(values) else None
