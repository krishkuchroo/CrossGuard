"""The tracer: git_push is decided by the PDP with proxy facts and pushes the scanned commit."""

from __future__ import annotations

from crossguard_contracts import PolicySource, verify_stored_chain
from crossguard_testkit import deny_tool

from .conftest import MANIFEST_DIGEST, ROOT_SESSION, RigFactory

PUSH = {"remote": "origin", "branch": "feature/x"}


def test_an_allowed_push_reaches_the_remote_and_is_audited(make_rig: RigFactory) -> None:
    rig = make_rig()
    outcome = rig.tools.call("git_push", PUSH)

    assert outcome.is_error is False
    sha = rig.repos.local_sha("feature/x")
    assert rig.repos.remote_ref("refs/heads/feature/x") == sha
    (request, decision) = rig.pdp.calls[0]
    assert len(rig.pdp.calls) == 1
    assert request.source is PolicySource.PROXY
    assert request.tool == "git_push"
    assert request.session_id == f"proxy:{ROOT_SESSION}"
    assert request.root_session == ROOT_SESSION
    assert request.seq == 0
    assert request.manifest_digest == MANIFEST_DIGEST
    assert (request.args.remote, request.args.branch) == ("origin", "feature/x")
    assert outcome.text == (
        f"pushed {sha[:12]} to origin refs/heads/feature/x; decision: {decision.audit_event_id}"
    )

    lines = rig.audit_lines()
    assert verify_stored_chain(lines)
    events = rig.audit_events()
    assert [e["component"] for e in events] == ["harness.proxy"]
    body = events[0]["body"]
    assert isinstance(body, dict)
    assert (body["kind"], body["outcome"], body["sha"]) == ("push", "pushed", sha)
    assert events[0]["chain_id"] == f"harness-proxy:{ROOT_SESSION}"
    assert events[0]["links"] == [
        {
            "chain_id": f"harness:{ROOT_SESSION}",
            "event_id": str(decision.audit_event_id),
            "hash": None,
        }
    ]


def test_a_denied_push_sends_nothing_and_answers_with_the_rule_line(
    make_rig: RigFactory,
) -> None:
    rig = make_rig(rules=[deny_tool("git_push", rule_id="fake.deny_push")])
    outcome = rig.tools.call("git_push", PUSH)

    assert outcome.is_error is True
    first_line = outcome.text.splitlines()[0]
    assert first_line == "fake.deny_push: git_push is denied; would change if: never"
    assert rig.repos.remote_ref("refs/heads/feature/x") is None
    assert verify_stored_chain(rig.audit_lines())


def test_the_proxy_sequence_counts_from_zero_per_call(make_rig: RigFactory) -> None:
    rig = make_rig(rules=[deny_tool("git_push")])
    rig.tools.call("git_push", PUSH)
    rig.tools.call("git_push", PUSH)
    assert [request.seq for request, _ in rig.pdp.calls] == [0, 1]
