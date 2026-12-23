"""Which findings a proof is asked for (spec 5.1, 5.2 step 6).

The list is decided from what code wrote: a finding's kind and novelty, and
the checks the corroborate stage put next to it. Nothing here reads a text a
model wrote.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Final

from crossguard_contracts import Check, CorroborationCheck, Finding, FindingKind, Novelty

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
