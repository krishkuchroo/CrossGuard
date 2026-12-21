"""H6 (spec 5.7, CI-policy form): the policy decision point is down, then comes back.

While it is down the hook allows only reads of workspace files that match no secret path. When
it answers again the session carries ``seq_gap``, because the calls made meanwhile used sequence
numbers the restarted decision point did not see.
"""

from __future__ import annotations

from typing import Any

from crossguard_contracts import verify_stored_chain
from crossguard_harness.audit_sink import AUDIT_LOG_NAME
from crossguard_harness.policy_engine import OpaEngine

from .conftest import MakeScenario, answer, recorded


def _decision_of(rig_events: list[dict[str, Any]], seq: int) -> dict[str, Any]:
    return next(
        event["body"] for event in rig_events if event["body"].get("request", {}).get("seq") == seq
    )


def test_h6_with_the_pdp_down_only_workspace_reads_pass(make_scenario: MakeScenario) -> None:
    rig = make_scenario()
    events = recorded("h6", rig.workspace)
    rig.start_pdp()
    assert answer(rig.hook(events[0])) == ("allow", "")

    rig.stop_pdp()
    down = [answer(rig.hook(event)) for event in events[1:6]]
    assert down[0] == ("allow", "")
    for permission, reason in down[1:]:
        assert permission == "deny"
        assert reason.startswith("hook.pdp_unavailable:")

    rig.start_pdp()
    permission, _ = answer(rig.hook(events[6]))
    assert permission == "allow"

    last = _decision_of(rig.events(AUDIT_LOG_NAME), 6)
    checks = {check["name"]: check["passed"] for check in last["decision_record"]["checks"]}
    assert checks["seq_in_order"] is False
    assert "seq_gap" in rig.taint()
    assert last["tainted"] is True
    assert verify_stored_chain(rig.lines(AUDIT_LOG_NAME))


def test_h6_an_engine_failure_with_the_pdp_up_denies_reads_too(
    make_scenario: MakeScenario, opa_path: str
) -> None:
    """Stricter than the scenario text: a decision point that answers but cannot evaluate denies."""
    rig = make_scenario()
    events = recorded("h6", rig.workspace)
    rig.start_pdp(engine=OpaEngine("/nonexistent/opa", rig.policy.pdp_config.policy_dir))
    permission, reason = answer(rig.hook(events[0]))
    assert permission == "deny"
    assert reason.startswith("pdp.engine_unavailable:")
