"""Turning a verified delivery into a trigger, or into a code-written reason to ignore it."""

from __future__ import annotations

from dataclasses import dataclass

from crossguard_pipeline import PullRequestLocator, PullRequestRef, WebhookError

Trigger = PullRequestRef | PullRequestLocator
"""Both carry ``repo``, ``repo_id``, ``pr_number``, ``installation_id`` and ``entry``."""


@dataclass(frozen=True)
class Ignored:
    """A delivery that starts nothing. ``reason`` is always a constant written in this package."""

    reason: str


def route_event(event: str, payload: dict[str, object]) -> Trigger | Ignored:
    """Map one verified delivery to a trigger or an ``Ignored``. Never raises."""
    if event == "pull_request":
        try:
            return PullRequestRef.from_pull_request_event(payload)
        except WebhookError:
            return Ignored("unsupported_payload")
    return Ignored("unsupported_event")
