"""Turning a verified delivery into a trigger, or into a code-written reason to ignore it.

The receiver uses a comment body only to recognise a command; the parsed command is discarded
here. Commands reach the gate from the GitHub API at the start of every run, not from the
webhook, so a re-run, a reconciler run and a comment-triggered run all see the same set.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import cast

from crossguard_pipeline import (
    EntryPoint,
    PullRequestLocator,
    PullRequestRef,
    WebhookError,
)
from crossguard_pipeline.types import ACCEPTED_PULL_REQUEST_ACTIONS

from .commands import parse_command

Trigger = PullRequestRef | PullRequestLocator
"""Both carry ``repo``, ``repo_id``, ``pr_number``, ``installation_id`` and ``entry``."""


@dataclass(frozen=True)
class Ignored:
    """A delivery that starts nothing. ``reason`` is always a constant written in this package."""

    reason: str


def _mapping(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise TypeError("expected an object")
    return cast("dict[str, object]", value)


def _str(value: object) -> str:
    if not isinstance(value, str):
        raise TypeError("expected a string")
    return value


def _int(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("expected an integer")
    return value


def route_event(event: str, payload: dict[str, object]) -> Trigger | Ignored:
    """Map one verified delivery to a trigger or an ``Ignored``. Never raises."""
    try:
        if event == "ping":
            return Ignored("ping")
        if event == "pull_request":
            return _pull_request(payload)
        if event == "check_run":
            return _check_run(payload)
        if event == "issue_comment":
            return _issue_comment(payload)
    except (WebhookError, KeyError, TypeError):
        return Ignored("unsupported_payload")
    return Ignored("unsupported_event")


def _pull_request(payload: dict[str, object]) -> Trigger | Ignored:
    if payload["action"] not in ACCEPTED_PULL_REQUEST_ACTIONS:
        return Ignored("unsupported_action")
    return PullRequestRef.from_pull_request_event(payload)


def _check_run(payload: dict[str, object]) -> Trigger | Ignored:
    if payload["action"] != "rerequested":
        return Ignored("unsupported_action")
    return PullRequestLocator.from_check_run_event(payload)


def _issue_comment(payload: dict[str, object]) -> Trigger | Ignored:
    if payload["action"] != "created":
        return Ignored("unsupported_action")
    issue = _mapping(payload["issue"])
    if "pull_request" not in issue:
        return Ignored("not_a_pull_request")
    comment = _mapping(payload["comment"])
    command = parse_command(
        _str(comment["body"]),
        approver_id=_int(_mapping(comment["user"])["id"]),
        comment_id=_int(comment["id"]),
    )
    if command is None:
        return Ignored("not_a_command")
    repository = _mapping(payload["repository"])
    installation = payload.get("installation")
    return PullRequestLocator(
        entry=EntryPoint.ISSUE_COMMENT_COMMAND,
        repo=_str(repository["full_name"]),
        repo_id=_int(repository["id"]),
        pr_number=_int(issue["number"]),
        installation_id=None if installation is None else _int(_mapping(installation)["id"]),
        head_sha=None,
    )
