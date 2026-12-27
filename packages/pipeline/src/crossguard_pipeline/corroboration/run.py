"""One run of the corroboration stage, and the two steps it is handed.

``run_corroboration`` grounds every verdict and every finding of the model's
own (C1), then calls two steps once each: the reason step (C2), which needs
no model, and the stability step (C3), which is the only place a model could
be called. The stage hands in ``reason_step.reason_step`` and
``stability.stability_step``. ``Steps()`` holds two functions that do
nothing, so a run with it writes ``c1`` and no other check.

Of a verdict this module reads ``finding_id``, ``disposition`` and
``reason_code``, and nothing else. It passes the verdict object on as the
envelope holds it. Of a model's own finding it reads nothing: ``netnew``
hands over the claim, the finding code wrote and the rule id the manifest
holds, and they are passed on. A step is this package's own code; a check it
returns is kept only under the step's own name, so no step can write
another's check.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Final

from crossguard_contracts import (
    Check,
    CorroborationCheck,
    Disposition,
    Eligibility,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    FindingVerdict,
    LineRange,
    NetNewFinding,
    ReasonCode,
    VerdictEnvelope,
)

from ..ports import LLMProvider
from ..types import (
    CorroboratedNetNew,
    CorroboratedVerdict,
    CorroborationResult,
    ReviewContext,
    TriageResult,
    VerifyResult,
)
from .grounding import C1, ground_verdict
from .head import HeadFiles
from .netnew import net_new_findings
from .options import CorroborationOptions

C2: Final = CorroborationCheck.C2_REASON_CHECK.value
C3: Final = CorroborationCheck.C3_STABILITY.value


@dataclass(frozen=True)
class VerdictEntry:
    """One verdict of the run on its way through the checks."""

    index: int
    """Its place in ``CorroborationResult.verdicts``."""
    envelope_index: int
    """The place in ``VerifyResult.envelopes`` of the envelope it came in."""
    verdict: FindingVerdict
    finding: Finding | None
    """The scanner finding the run holds for the verdict's id, or ``None``."""
    checks: tuple[Check, ...]
    """The checks written so far."""


@dataclass(frozen=True)
class NetNewEntry:
    """One grounded net-new finding of the run on its way through the checks."""

    index: int
    """Its place in ``CorroborationResult.net_new``."""
    envelope_index: int
    """The envelope of the first claim that made it."""
    claim: NetNewFinding
    """The model's claim as the envelope holds it."""
    finding: Finding
    """The finding code wrote from the claim."""
    manifest_rule: str | None
    """The cited rule's id as the default branch's manifest writes it, or ``None``."""
    checks: tuple[Check, ...]
    """The checks written so far."""
    places: tuple[LineRange, ...] = ()
    """The lines of the claim and of every claim merged into it."""


@dataclass(frozen=True)
class ReasonAsk:
    """One dismissal whose reason is to be checked against the code."""

    index: int
    """``VerdictEntry.index`` of the verdict."""
    finding: Finding
    reason: ReasonCode


ReasonStep = Callable[[ReviewContext, HeadFiles, Sequence[ReasonAsk]], Mapping[int, Check]]
"""Called once a run. The answer is keyed by ``ReasonAsk.index``; an index that
is left out means that no reason check was run for that verdict."""


@dataclass(frozen=True)
class StabilityAsk:
    """Everything the stability step may read: the stage's own arguments, the
    head files, and the entries with their checks so far."""

    ctx: ReviewContext
    triaged: TriageResult
    verified: VerifyResult
    llm: LLMProvider
    eligibility: Eligibility | None
    options: CorroborationOptions
    head: HeadFiles
    verdicts: tuple[VerdictEntry, ...]
    net_new: tuple[NetNewEntry, ...]


@dataclass(frozen=True)
class StabilityOutcome:
    """What the stability step did. Both mappings are keyed by entry index; an
    index that is left out means that no stability check was completed."""

    verdict_checks: Mapping[int, Check]
    net_new_checks: Mapping[int, Check]
    envelopes: tuple[VerdictEnvelope, ...] = ()
    """One envelope for each call that returned a valid verdict, in call order."""
    not_completed: int = 0
    skipped_by_cap: int = 0
    no_c3: Mapping[int, str] = field(default_factory=dict[int, str])
    """For a verdict that was to be asked about again and got no check, why, by
    entry index."""


StabilityStep = Callable[[StabilityAsk], StabilityOutcome]
"""Called once a run, and not at all for a run that is known to be ineligible."""


def no_reason_check(
    ctx: ReviewContext, head: HeadFiles, asks: Sequence[ReasonAsk]
) -> Mapping[int, Check]:
    """The reason step that checks nothing."""
    del ctx, head, asks
    return {}


def no_stability(ask: StabilityAsk) -> StabilityOutcome:
    """The stability step that makes no call."""
    del ask
    return StabilityOutcome({}, {})


@dataclass(frozen=True)
class Steps:
    """The two steps of a run after grounding."""

    reason: ReasonStep = no_reason_check
    stability: StabilityStep = no_stability


def _held_findings(triaged: TriageResult) -> dict[str, Finding]:
    """The scanner's SAST findings with a file and lines, by id.

    Anchor: the findings are the ones triage holds, written by the scan. An
    id that names more than one finding names none here.
    """
    seen = Counter(finding.finding_id for finding in triaged.findings)
    return {
        finding.finding_id: finding
        for finding in triaged.findings
        if seen[finding.finding_id] == 1
        and finding.source is FindingSource.SCANNER
        and finding.kind is FindingKind.SCANNER_FINDING
        and finding.finding_class is FindingClass.SAST
        and finding.file is not None
        and finding.lines is not None
    }


def _ground_verdicts(
    triaged: TriageResult, verified: VerifyResult, head: HeadFiles
) -> list[VerdictEntry]:
    """Every verdict for a finding its call was given, in call order, with ``c1``."""
    held = _held_findings(triaged)
    entries: list[VerdictEntry] = []
    for envelope_index, envelope in enumerate(verified.envelopes):
        given = frozenset(envelope.given_finding_ids)
        for verdict in envelope.verdict.verdicts:
            if verdict.finding_id not in given:
                continue
            finding = held.get(verdict.finding_id)
            check = ground_verdict(verdict, finding, envelope, head)
            entries.append(
                VerdictEntry(
                    index=len(entries),
                    envelope_index=envelope_index,
                    verdict=verdict,
                    finding=finding,
                    checks=() if check is None else (check,),
                )
            )
    return entries


def _reason_asks(entries: Sequence[VerdictEntry]) -> list[ReasonAsk]:
    """One ask for every dismissal with a reason code and a held finding,
    whatever its ``c1`` says."""
    asks: list[ReasonAsk] = []
    for entry in entries:
        verdict, finding = entry.verdict, entry.finding
        if verdict.disposition is not Disposition.FALSE_POSITIVE or finding is None:
            continue
        if verdict.reason_code is not None:
            asks.append(ReasonAsk(index=entry.index, finding=finding, reason=verdict.reason_code))
    return asks


def _named(checks: Mapping[int, Check], index: int, name: str) -> tuple[Check, ...]:
    """The check a step returned for ``index``, when it has the step's own name."""
    check = checks.get(index)
    return () if check is None or check.name != name else (check,)


def _failed(checks: Sequence[Check], name: str) -> bool:
    return any(check.name == name and not check.passed for check in checks)


def run_corroboration(
    ctx: ReviewContext,
    triaged: TriageResult,
    verified: VerifyResult,
    llm: LLMProvider,
    *,
    eligibility: Eligibility | None,
    options: CorroborationOptions | None,
    steps: Steps,
) -> CorroborationResult:
    """Ground every verdict and claim, ask the two steps, and assemble the result.

    Every verdict of every envelope whose finding id was given to that call
    becomes one entry, in call order, with its ``c1`` check (none for
    ``needs_human``). Every grounded claim of the model's own becomes one
    finding with a passed ``c1``; one that is not grounded becomes nothing.
    The reason step is asked once, for every dismissal with a reason code and
    a held finding, grounded or not, eligible or not: it calls no model. The
    stability step is asked once, unless ``eligibility`` was given and is not
    eligible. The checks of an entry are in the order ``c1``, ``c2``, ``c3``.

    ``dropped_ungrounded`` counts the verdicts whose ``c1`` failed, which stay
    in the result with that check, and the claims that became nothing, which
    ``dropped_net_new`` lists by reason. A claim merged into an earlier one is
    counted in ``merged_net_new`` only. Equal arguments give an equal result
    as long as the steps do.
    """
    opts = options if options is not None else CorroborationOptions()
    head = HeadFiles(ctx)
    entries = _ground_verdicts(triaged, verified, head)
    made = net_new_findings(ctx, verified, head)
    grounded = Check(name=C1, passed=True)
    net_new = [
        NetNewEntry(
            index=index,
            envelope_index=envelope_index,
            claim=claim,
            finding=finding,
            manifest_rule=rule,
            checks=(grounded,),
            places=places,
        )
        for index, (claim, finding, rule, envelope_index, places) in enumerate(made.kept)
    ]

    asks = _reason_asks(entries)
    asked = frozenset(ask.index for ask in asks)
    reasons = steps.reason(ctx, head, asks)
    entries = [
        replace(entry, checks=(*entry.checks, *_named(reasons, entry.index, C2)))
        if entry.index in asked
        else entry
        for entry in entries
    ]

    outcome = StabilityOutcome({}, {})
    if eligibility is None or eligibility.eligible:
        outcome = steps.stability(
            StabilityAsk(
                ctx=ctx,
                triaged=triaged,
                verified=verified,
                llm=llm,
                eligibility=eligibility,
                options=opts,
                head=head,
                verdicts=tuple(entries),
                net_new=tuple(net_new),
            )
        )

    return CorroborationResult(
        verdicts=tuple(
            CorroboratedVerdict(
                verdict=entry.verdict,
                checks=(*entry.checks, *_named(outcome.verdict_checks, entry.index, C3)),
                no_c3=outcome.no_c3.get(entry.index, ""),
            )
            for entry in entries
        ),
        net_new=tuple(
            CorroboratedNetNew(
                finding=entry.finding,
                checks=(*entry.checks, *_named(outcome.net_new_checks, entry.index, C3)),
                manifest_rule=rule,
            )
            for entry, (_, _, rule, _, _) in zip(net_new, made.kept, strict=True)
        ),
        dropped_ungrounded=sum(1 for entry in entries if _failed(entry.checks, C1))
        + sum(dropped.count for dropped in made.dropped),
        stability_envelopes=tuple(outcome.envelopes),
        stability_not_completed=outcome.not_completed,
        stability_skipped_by_cap=outcome.skipped_by_cap,
        dropped_net_new=made.dropped,
        merged_net_new=made.merged,
    )
