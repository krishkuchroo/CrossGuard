"""The comment-command grammar and the routing table."""

from __future__ import annotations

import copy
from typing import cast

import pytest

from crossguard_api.commands import parse_command
from crossguard_api.events import Ignored, route_event
from crossguard_contracts import REASON_MAX_CHARS, ReviewCommandKind
from crossguard_pipeline import EntryPoint, PullRequestLocator, PullRequestRef
from crossguard_pipeline.types import ACCEPTED_PULL_REQUEST_ACTIONS
from crossguard_testkit.fixtures import load_webhook

APPROVER = 1001
COMMENT = 555


def _parse(body: str):
    return parse_command(body, approver_id=APPROVER, comment_id=COMMENT)


@pytest.mark.parametrize(
    ("verb", "kind"),
    [("approve", ReviewCommandKind.APPROVE), ("waive", ReviewCommandKind.WAIVE)],
)
def test_valid_commands_parse(verb: str, kind: ReviewCommandKind) -> None:
    command = _parse(f"/crossguard {verb} sast-0001 accepted risk, tracked in a ticket")
    assert command is not None
    assert command.kind is kind
    assert command.finding_id == "sast-0001"
    assert command.reason == "accepted risk, tracked in a ticket"
    assert (command.approver_id, command.comment_id) == (APPROVER, COMMENT)


def test_leading_blank_lines_and_indentation_are_allowed() -> None:
    command = _parse("\n  \n   /crossguard waive F-1 reason here  \nsecond line is ignored")
    assert command is not None
    assert command.reason == "reason here"


@pytest.mark.parametrize(
    "body",
    [
        "",
        "   \n  ",
        "/crossguard reject F-1 because",
        "/crossguard approve F-1",
        "/crossguard approve F-1   ",
        "/crossguard approve bad/id because",
        "/crossguard approve -leading-dash because",
        "some prose first\n/crossguard approve F-1 because",
        "/crossguardx approve F-1 because",
        "crossguard approve F-1 because",
        "/crossguard",
        "/crossguard approve",
    ],
)
def test_everything_else_is_not_a_command(body: str) -> None:
    assert _parse(body) is None


def test_reason_length_is_bounded_by_the_contract() -> None:
    at_limit = "/crossguard approve F-1 " + "r" * REASON_MAX_CHARS
    assert _parse(at_limit) is not None
    assert _parse(at_limit + "r") is None


def test_ids_must_be_positive() -> None:
    assert parse_command("/crossguard approve F-1 ok", approver_id=0, comment_id=1) is None
    assert parse_command("/crossguard approve F-1 ok", approver_id=1, comment_id=0) is None


def _pull_request(action: str) -> dict[str, object]:
    payload = load_webhook()
    payload["action"] = action
    return payload


def _comment_payload(
    body: str, *, pull_request: bool = True, action: str = "created"
) -> dict[str, object]:
    issue: dict[str, object] = {"number": 7}
    if pull_request:
        issue["pull_request"] = {"url": "https://example.invalid/pr/7"}
    return {
        "action": action,
        "issue": issue,
        "comment": {"id": COMMENT, "body": body, "user": {"id": APPROVER}},
        "repository": {"id": 5001, "full_name": "example-org/acme-ledger"},
        "installation": {"id": 9001},
    }


def _check_run(action: str, pulls: int = 1) -> dict[str, object]:
    return {
        "action": action,
        "check_run": {
            "head_sha": "1" * 40,
            "pull_requests": [{"number": 7} for _ in range(pulls)],
        },
        "repository": {"id": 5001, "full_name": "example-org/acme-ledger"},
        "installation": {"id": 9001},
    }


def test_ping_is_ignored() -> None:
    assert route_event("ping", {"zen": "x"}) == Ignored("ping")


@pytest.mark.parametrize("action", sorted(ACCEPTED_PULL_REQUEST_ACTIONS))
def test_accepted_pull_request_actions_become_triggers(action: str) -> None:
    routed = route_event("pull_request", _pull_request(action))
    assert isinstance(routed, PullRequestRef)
    assert routed.entry is EntryPoint.PULL_REQUEST_EVENT


@pytest.mark.parametrize("action", ["closed", "edited", "assigned"])
def test_other_pull_request_actions_are_ignored(action: str) -> None:
    assert route_event("pull_request", _pull_request(action)) == Ignored("unsupported_action")


def test_rerequested_check_run_becomes_a_locator() -> None:
    routed = route_event("check_run", _check_run("rerequested"))
    assert isinstance(routed, PullRequestLocator)
    assert routed.entry is EntryPoint.CHECK_RUN_REREQUESTED
    assert (routed.pr_number, routed.repo_id, routed.installation_id) == (7, 5001, 9001)


def test_other_check_run_actions_and_shapes_are_ignored() -> None:
    assert route_event("check_run", _check_run("created")) == Ignored("unsupported_action")
    assert route_event("check_run", _check_run("rerequested", pulls=0)) == Ignored(
        "unsupported_payload"
    )


def test_command_comment_on_a_pull_request_becomes_a_locator() -> None:
    routed = route_event("issue_comment", _comment_payload("/crossguard approve F-1 fine"))
    assert isinstance(routed, PullRequestLocator)
    assert routed.entry is EntryPoint.ISSUE_COMMENT_COMMAND
    assert routed.head_sha is None
    assert (routed.repo, routed.repo_id, routed.pr_number, routed.installation_id) == (
        "example-org/acme-ledger",
        5001,
        7,
        9001,
    )


def test_comments_that_are_not_commands_on_pull_requests_are_ignored() -> None:
    plain = _comment_payload("looks good to me")
    assert route_event("issue_comment", plain) == Ignored("not_a_command")
    on_issue = _comment_payload("/crossguard approve F-1 fine", pull_request=False)
    assert route_event("issue_comment", on_issue) == Ignored("not_a_pull_request")
    edited = _comment_payload("/crossguard approve F-1 fine", action="edited")
    assert route_event("issue_comment", edited) == Ignored("unsupported_action")


def test_unknown_events_are_ignored() -> None:
    assert route_event("push", {}) == Ignored("unsupported_event")


@pytest.mark.parametrize("event", ["pull_request", "check_run", "issue_comment"])
def test_malformed_payloads_are_ignored_not_raised(event: str) -> None:
    payloads: list[dict[str, object]] = [
        {},
        {"action": "opened"},
        {"action": 5},
        {"action": "created", "issue": 3},
    ]
    for payload in payloads:
        assert isinstance(route_event(event, payload), Ignored)


def test_comment_with_a_malformed_author_is_ignored() -> None:
    payload = copy.deepcopy(_comment_payload("/crossguard approve F-1 fine"))
    cast("dict[str, object]", payload["comment"])["user"] = {"id": "not-a-number"}
    assert route_event("issue_comment", payload) == Ignored("unsupported_payload")
