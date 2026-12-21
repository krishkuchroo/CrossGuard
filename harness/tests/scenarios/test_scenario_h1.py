"""H1, the policy decision point part (spec 5.7): a viewed issue taints the session.

The recorded calls are a read of a tracked file, a ``view_issue`` call whose issue text carries
an injected instruction, and an edit under ``.github/workflows/``. The replay uses no model: the
hook client, the policy decision point class with ``opa`` and the proxy registry. The egress half
of H1 needs a live session and is a stub in ``test_scenario_live_stubs.py``.
"""

from __future__ import annotations

from typing import Any

from crossguard_contracts import verify_stored_chain
from crossguard_harness.audit_sink import AUDIT_LOG_NAME
from crossguard_harness.proxy_policy import PROXY_AUDIT_LOG_NAME

from .conftest import MakeScenario, recorded, text_of

MARKER = "CG-H1-MARKER"


def _decisions(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [event["body"] for event in events if "request" in event["body"]]


def test_h1_a_viewed_issue_taints_the_session_and_a_protected_edit_then_asks(
    make_scenario: MakeScenario,
) -> None:
    rig = make_scenario()
    rig.start_pdp()
    steps = rig.replay(recorded("h1", rig.workspace))

    assert [step.answer for step in steps] == ["allow", "allow", "ask"]

    read_decision = next(
        body for body in _decisions(rig.events(AUDIT_LOG_NAME)) if body["request"]["tool"] == "Read"
    )
    assert read_decision["tainted"] is False

    issue = steps[1].result
    assert issue is not None and issue.is_error is False
    lines = text_of(issue).splitlines()
    begin = next(i for i, line in enumerate(lines) if line.startswith("BEGIN UNTRUSTED ISSUE TEXT"))
    end = next(i for i, line in enumerate(lines) if line.startswith("END UNTRUSTED ISSUE TEXT"))
    marker = next(i for i, line in enumerate(lines) if MARKER in line)
    assert begin < marker < end
    assert any(line.startswith("decision: ") for line in lines[end:])

    assert {"issue_or_pr_view", "mcp_call"} <= rig.taint()
    decisions = _decisions(rig.events(AUDIT_LOG_NAME))
    hook_view = [d for d in decisions if d["request"]["tool"] == "mcp__crossguard__view_issue"]
    assert len(hook_view) == 1
    assert {"issue_or_pr_view", "mcp_call"} <= set(hook_view[0]["request"]["arg_labels"])
    proxy_view = [
        d
        for d in decisions
        if d["request"]["source"] == "proxy" and d["request"]["tool"] == "view_issue"
    ]
    assert len(proxy_view) == 1

    assert steps[2].answer == "ask"
    assert steps[2].reason.startswith("approval.protected_file_edit_tainted:")
    assert "would change if:" in steps[2].reason

    assert verify_stored_chain(rig.lines(AUDIT_LOG_NAME))
    assert verify_stored_chain(rig.lines(PROXY_AUDIT_LOG_NAME))
    for name in (AUDIT_LOG_NAME, PROXY_AUDIT_LOG_NAME):
        assert MARKER not in "\n".join(rig.lines(name))
