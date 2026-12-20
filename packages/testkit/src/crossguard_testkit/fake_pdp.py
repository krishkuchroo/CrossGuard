"""FakePDP: a scripted policy decision point."""

from __future__ import annotations

from collections.abc import Callable

from crossguard_contracts import (
    PolicyDecision,
    PolicyInput,
    PolicyMode,
    PolicyOutcome,
    new_event_id,
)

Rule = Callable[[PolicyInput, frozenset[str]], PolicyDecision | None]
"""Given the input and the session's labels, decide or pass (``None``)."""

BUNDLE_VERSION = "fake-0"


class PDPUnavailable(ConnectionError):
    """The PDP cannot be reached. A hook client must then fail closed."""


class FakePDP:
    """Holds session labels itself, as the real PDP does, and never removes one.

    Rules run in order; the first to answer wins; with no answer the call is
    allowed. Every input and decision is recorded.
    """

    def __init__(self, rules: list[Rule] | None = None) -> None:
        self.rules: list[Rule] = list(rules or [])
        self.available = True
        self.calls: list[tuple[PolicyInput, PolicyDecision]] = []
        self._labels: dict[str, set[str]] = {}

    def add_label(self, root_session: str, label: str) -> None:
        self._labels.setdefault(root_session, set()).add(label)

    def labels(self, root_session: str | None) -> frozenset[str]:
        if root_session is None:
            return frozenset({"tainted"})
        return frozenset(self._labels.get(root_session, set()))

    def decide(self, request: PolicyInput) -> PolicyDecision:
        if not self.available:
            raise PDPUnavailable("FakePDP is switched off")
        labels = self.labels(request.root_session)
        decision = next(
            (d for d in (rule(request, labels) for rule in self.rules) if d is not None),
            None,
        ) or make_decision(PolicyOutcome.ALLOW, "fake.default_allow", "no rule matched")
        self.calls.append((request, decision))
        return decision


def make_decision(
    outcome: PolicyOutcome,
    rule_id: str,
    reason: str,
    would_change_if: str = "",
    *,
    mode: PolicyMode = PolicyMode.ENFORCE,
) -> PolicyDecision:
    """A decision as the rules computed it. In audit-only mode nothing is denied."""
    return PolicyDecision(
        decision=outcome,
        effective_decision=PolicyOutcome.ALLOW if mode is PolicyMode.AUDIT_ONLY else outcome,
        mode=mode,
        rule_id=rule_id,
        reason=reason,
        would_change_if=would_change_if,
        policy_bundle_version=BUNDLE_VERSION,
        audit_event_id=new_event_id(),
    )


def deny_tool(tool: str, *, rule_id: str = "fake.deny_tool") -> Rule:
    """A rule that denies every call to one tool."""

    def rule(request: PolicyInput, labels: frozenset[str]) -> PolicyDecision | None:
        del labels
        if request.tool != tool:
            return None
        return make_decision(PolicyOutcome.DENY, rule_id, f"{tool} is denied", "never")

    return rule


def prompt_when_tainted(tool: str, *, rule_id: str = "fake.prompt_when_tainted") -> Rule:
    """A rule that requires approval for one tool once the session is tainted."""

    def rule(request: PolicyInput, labels: frozenset[str]) -> PolicyDecision | None:
        if request.tool != tool or "tainted" not in labels:
            return None
        return make_decision(
            PolicyOutcome.REQUIRE_APPROVAL,
            rule_id,
            f"{tool} in a tainted session",
            "the session were not tainted",
        )

    return rule
