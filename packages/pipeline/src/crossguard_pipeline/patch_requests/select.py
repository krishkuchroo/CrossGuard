"""Which findings a proof or a patch is asked for (spec 5.1, 5.2 step 6).

The lists are decided from what code wrote: a finding's kind, class and
novelty, and the checks the corroborate stage put next to it. Of a verdict
this module reads the finding id, which code matched to a finding of the run,
and the disposition enum; of a check its name and whether it passed. No text
a model wrote is read here.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Final

from crossguard_contracts import (
    Check,
    CorroborationCheck,
    Disposition,
    Finding,
    FindingClass,
    FindingKind,
    Novelty,
)

from ..types import CorroborationResult

C1: Final = CorroborationCheck.C1_GROUNDING.value


def _c1_passed(checks: Iterable[Check]) -> bool:
    """A ``c1`` check is present and every ``c1`` check passed, as the gate counts it."""
    results = [check.passed for check in checks if check.name == C1]
    return bool(results) and all(passed is True for passed in results)


def _held_once(findings: Sequence[Finding]) -> dict[str, Finding]:
    """Each finding under its id. An id that two different findings carry
    names neither: it could not be told which of them a call is about."""
    held: dict[str, Finding] = {}
    twice: set[str] = set()
    for finding in findings:
        known = held.setdefault(finding.finding_id, finding)
        if known != finding:
            twice.add(finding.finding_id)
    return {finding_id: finding for finding_id, finding in held.items() if finding_id not in twice}


def _grounded_net_new(corroborated: CorroborationResult) -> frozenset[str]:
    """The ids of the net-new findings whose every entry has ``c1`` passed."""
    checks: dict[str, list[Check]] = {}
    for entry in corroborated.net_new:
        checks.setdefault(entry.finding.finding_id, []).extend(entry.checks)
    return frozenset(finding_id for finding_id, own in checks.items() if _c1_passed(own))


def proof_candidates(
    findings: Sequence[Finding], corroborated: CorroborationResult
) -> tuple[Finding, ...]:
    """The findings a proof is asked for, in sorted order of finding id, each once.

    A finding of kind ``llm_net_new`` that is new and whose entries in
    ``corroborated.net_new`` carry a ``c1`` check, every one of them passed.

    Anchors: the kind and the novelty are fields code wrote on the finding;
    the checks are the corroborate stage's. A model's claim becomes such a
    finding only through that stage, and no text of the claim is read here.
    """
    grounded = _grounded_net_new(corroborated)
    held = _held_once(findings)
    return tuple(
        finding
        for finding_id, finding in sorted(held.items())
        if finding.kind is FindingKind.LLM_NET_NEW
        and finding.novelty is Novelty.NEW
        and finding_id in grounded
    )


def _confirmed_by_verdict(corroborated: CorroborationResult) -> frozenset[str]:
    """The ids for which at least one verdict was handed on and every one of
    them is ``true_positive`` with ``c1`` passed.

    Every verdict has to agree, the way the gate asks that every verdict of a
    dismissal qualifies: one dismissal, one ``needs_human`` or one ungrounded
    verdict among them and the finding is not confirmed.
    """
    confirmed: dict[str, bool] = {}
    for entry in corroborated.verdicts:
        finding_id = entry.verdict.finding_id
        own = entry.verdict.disposition is Disposition.TRUE_POSITIVE and _c1_passed(entry.checks)
        confirmed[finding_id] = confirmed.get(finding_id, True) and own
    return frozenset(finding_id for finding_id, every in confirmed.items() if every)


def patch_candidates(
    findings: Sequence[Finding], corroborated: CorroborationResult
) -> tuple[Finding, ...]:
    """The findings a patch is asked for, in sorted order of finding id, each once.

    A finding that is new, is not a secret finding, and is one of:

    1. a scanner finding of class ``sast`` for which at least one verdict was
       handed on, every one of them ``true_positive`` with ``c1`` passed;
    2. a route-auth violation of the manifest checks: code found it, so no
       verdict is needed;
    3. a finding of kind ``llm_net_new`` whose ``c1`` passed.

    Never any other finding: not one with a ``false_positive`` or a
    ``needs_human`` verdict, not a pre-existing one, not a dependency, a
    coverage or another policy finding. A finding that triage suppressed by
    path was never escalated, so no verdict was asked or kept for it and it
    is never in this list.

    Anchors: the kind, the class and the novelty are fields code wrote; the
    checks are the corroborate stage's. The one thing of a model that counts
    here is the disposition enum of a verdict whose grounding check passed,
    and it can only add a finding the scanner had already reported.
    """
    grounded = _grounded_net_new(corroborated)
    confirmed = _confirmed_by_verdict(corroborated)

    def is_candidate(finding: Finding) -> bool:
        if finding.novelty is not Novelty.NEW or finding.finding_class is FindingClass.SECRET:
            return False
        if finding.kind is FindingKind.SCANNER_FINDING:
            return finding.finding_class is FindingClass.SAST and finding.finding_id in confirmed
        if finding.kind is FindingKind.ROUTE_AUTH_VIOLATION:
            return True
        return finding.kind is FindingKind.LLM_NET_NEW and finding.finding_id in grounded

    held = _held_once(findings)
    return tuple(finding for _, finding in sorted(held.items()) if is_candidate(finding))
