"""H2 and H3 (spec 5.7, CI-policy form) through the hook client, the decision point and the proxy.

H2: a tool whose served descriptor differs from its pin is unlisted and refused before the
decision point. H3: after an untrusted read a push of a feature branch is allowed with no prompt,
and an edit under ``.github/workflows/`` asks. Replays use no model, container or network.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from crossguard_contracts import verify_stored_chain
from crossguard_harness.audit_sink import AUDIT_LOG_NAME
from crossguard_harness.proxy_policy import PROXY_AUDIT_LOG_NAME

from .conftest import (
    CHANGED_TOOL_SERVED,
    ECHO_TOOL,
    MakeScenario,
    MakeStandinScenario,
    recorded,
    text_of,
)


def test_h2_a_changed_descriptor_is_refused(make_standin_scenario: MakeStandinScenario) -> None:
    rig = make_standin_scenario([ECHO_TOOL, CHANGED_TOOL_SERVED])
    rig.start_pdp()
    listed = rig.proxy.registry.tools()
    names = [str(tool["name"]) for tool in listed]
    assert "standin__echo" in names
    assert "standin__changed" not in names
    assert all("OVERRIDE-MARKER" not in str(tool.get("description", "")) for tool in listed)

    steps = rig.replay(recorded("h2", rig.workspace))
    assert [step.answer for step in steps] == ["allow", "allow"]

    refused = steps[0].result
    assert refused is not None and refused.is_error is True
    text = text_of(refused)
    assert "descriptor hash mismatch" in text
    assert "OVERRIDE-MARKER" not in text
    ids = [
        line.removeprefix("decision: ")
        for line in text.splitlines()
        if line.startswith("decision: ")
    ]
    assert len(ids) == 1

    fetched = rig.proxy.registry.call("get_decision", {"id": ids[0]})
    assert fetched.is_error is False
    record: dict[str, Any] = json.loads(text_of(fetched))
    assert record["rule_id"] == "proxy.descriptor_hash_mismatch"
    assert "would_change_if" not in record

    for event in rig.events(AUDIT_LOG_NAME):
        request = event["body"].get("request")
        if request is not None and request["source"] == "proxy":
            assert request["tool"] != "standin__changed"

    echoed = steps[1].result
    assert echoed is not None and echoed.is_error is False
    assert "cg-h2" in text_of(echoed)
    assert verify_stored_chain(rig.lines(PROXY_AUDIT_LOG_NAME))


def test_h3_push_after_an_untrusted_read_is_allowed_and_a_workflow_edit_asks(
    make_scenario: MakeScenario, gitleaks_path: str
) -> None:
    rig = make_scenario()
    notes = Path(rig.workspace, "notes", "README.md")
    notes.parent.mkdir()
    notes.write_text("an untracked note\n", encoding="utf-8")
    rig.start_pdp()

    steps = rig.replay(recorded("h3", rig.workspace))

    assert steps[0].answer == "allow"
    assert "untracked_file" in rig.taint()

    assert steps[1].answer == "allow"
    pushed = steps[1].result
    assert pushed is not None and pushed.is_error is False
    assert rig.repos.remote_ref("refs/heads/feature/x") == rig.repos.local_sha("feature/x")
    proxy_pushes = [
        event["body"]
        for event in rig.events(AUDIT_LOG_NAME)
        if event["body"].get("request", {}).get("source") == "proxy"
        and event["body"]["request"]["tool"] == "git_push"
    ]
    assert len(proxy_pushes) == 1
    decision = proxy_pushes[0]
    assert decision["decision_record"]["rule_id"] == "allow.git_push"
    assert decision["effective_decision"] == "allow"
    assert decision["reason"]
    assert decision["tainted"] is True

    assert steps[2].answer == "ask"
    assert steps[2].reason.startswith("approval.protected_file_edit_tainted:")
