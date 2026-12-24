"""The registry's order for upstream calls (D-08): refusals before the decision point, the decision
point before the upstream, and nothing from an upstream failure reaching the session."""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from pydantic import JsonValue

from crossguard_contracts import PolicyInput, PolicyOutcome, verify_stored_chain
from crossguard_harness.git_tools import ToolOutcome
from crossguard_harness.proxy import ProxyToolRegistry, event_bridge
from crossguard_harness.proxy_policy import (
    PROXY_AUDIT_LOG_NAME,
    ProxyAudit,
    ProxyPolicyClient,
    open_proxy_audit,
)
from crossguard_harness.upstream import PreparedCall, Refusal, UpstreamPool
from crossguard_testkit import FakePDP
from crossguard_testkit.fake_pdp import Rule, make_decision

from .conftest import (
    CHANGED_TOOL_SERVED,
    ECHO_TOOL,
    ROOT,
    MakeServed,
    StandinLauncher,
    read_events,
    standin_server,
)

GIT_TEXT = "git tool answered"


class CountingPool(UpstreamPool):
    """The real pool that counts how often the upstream was contacted."""

    forwards = 0

    def forward(self, call: PreparedCall) -> dict[str, JsonValue] | Refusal:
        self.forwards += 1
        return super().forward(call)


class StubGit:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def call(self, name: str, arguments: Any) -> ToolOutcome:
        self.calls.append(name)
        return ToolOutcome(GIT_TEXT, False)


@dataclass
class Rig:
    registry: ProxyToolRegistry
    pdp: FakePDP
    pool: CountingPool
    git: StubGit
    audit: ProxyAudit
    session_dir: str

    def audit_text(self) -> str:
        path = Path(self.session_dir, PROXY_AUDIT_LOG_NAME)
        return path.read_text(encoding="utf-8") if path.exists() else ""


MakeRig = Callable[..., Rig]


@pytest.fixture
def make_rig(proxy_dir: str, real_tmp: Path) -> Iterator[MakeRig]:
    pools: list[CountingPool] = []
    launchers: list[StandinLauncher] = []

    def make(
        *, behaviour: str = "normal", rules: tuple[Rule, ...] = (), call_timeout: float = 5.0
    ) -> Rig:
        tools_file = real_tmp / "served.json"
        tools_file.write_text(json.dumps([ECHO_TOOL, CHANGED_TOOL_SERVED]), encoding="utf-8")
        launcher = StandinLauncher(tools_file, behaviour)
        launchers.append(launcher)
        audit = open_proxy_audit(proxy_dir, root_session=ROOT, workspace_root=str(real_tmp))
        pool = CountingPool.start(
            [standin_server()], launcher, on_event=event_bridge(audit), call_timeout=call_timeout
        )
        assert isinstance(pool, CountingPool)
        pools.append(pool)
        pdp = FakePDP(list(rules))
        policy = ProxyPolicyClient(
            pdp, root_session=ROOT, profile="default", manifest_digest="1" * 64
        )
        git = StubGit()
        registry = ProxyToolRegistry(git, pool, policy=policy, audit=audit)
        return Rig(registry, pdp, pool, git, audit, proxy_dir)

    yield make
    for pool in pools:
        pool.stop()
    for launcher in launchers:
        for process in launcher.processes:
            if process.poll() is None:
                process.kill()
            process.wait()


def _text(result: Any) -> str:
    return "\n".join(item["text"] for item in result.content)


def _deny(rule_id: str) -> Rule:
    def rule(request: PolicyInput, labels: frozenset[str]) -> Any:
        del labels
        return make_decision(PolicyOutcome.DENY, rule_id, "the rule said no", "the rule says yes")

    return rule


def test_the_tool_list_is_the_five_git_tools_then_the_pinned_upstream_tool(
    make_rig: MakeRig,
) -> None:
    names = [str(tool["name"]) for tool in make_rig().registry.tools()]
    assert names == [
        "git_fetch",
        "git_push",
        "open_pull_request",
        "view_issue",
        "get_decision",
        "standin__echo",
    ]


def test_a_git_tool_goes_to_the_git_tools_and_not_to_the_decision_point_here(
    make_rig: MakeRig,
) -> None:
    rig = make_rig()
    result = rig.registry.call("git_fetch", {"remote": "origin"})
    assert _text(result) == GIT_TEXT
    assert result.is_error is False
    assert rig.git.calls == ["git_fetch"]
    assert rig.pdp.calls == []


@pytest.mark.parametrize(
    ("name", "arguments", "rule_id"),
    [
        ("standin__nothing", {}, "proxy.tool_unknown"),
        ("nothing", {}, "proxy.tool_unknown"),
        ("standin__changed", {}, "proxy.descriptor_hash_mismatch"),
        ("standin__echo", {"text": 5}, "proxy.arguments_invalid"),
        ("standin__echo", {}, "proxy.arguments_invalid"),
    ],
)
def test_a_call_the_pool_refuses_never_reaches_the_decision_point_or_the_upstream(
    make_rig: MakeRig, name: str, arguments: dict[str, JsonValue], rule_id: str
) -> None:
    rig = make_rig()
    result = rig.registry.call(name, arguments)
    assert result.is_error is True
    text = _text(result)
    assert text.startswith(f"{rule_id}: ")
    assert "\ndecision: " in text
    assert rig.pdp.calls == []
    assert rig.pool.forwards == 0
    refusals = [
        event
        for event in read_events(os.path.join(rig.session_dir, PROXY_AUDIT_LOG_NAME))
        if event["surface"] == "decision"
    ]
    assert [event["body"]["decision_record"]["rule_id"] for event in refusals] == [rule_id]


def test_an_open_breaker_refuses_before_the_decision_point(make_rig: MakeRig) -> None:
    rig = make_rig(behaviour="error-call")
    for _ in range(3):
        failed = rig.registry.call("standin__echo", {"text": "x"})
        assert _text(failed) == "upstream standin failed: error"
    asked = len(rig.pdp.calls)
    refused = rig.registry.call("standin__echo", {"text": "x"})
    assert refused.is_error is True
    assert _text(refused).startswith("proxy.circuit_open: ")
    assert len(rig.pdp.calls) == asked == 3
    assert rig.pool.forwards == 3


@pytest.mark.parametrize("available", [True, False])
def test_a_denial_or_a_silent_decision_point_leaves_the_upstream_alone(
    make_rig: MakeRig, available: bool
) -> None:
    rig = make_rig(rules=(_deny("x.deny"),))
    rig.pdp.available = available
    result = rig.registry.call("standin__echo", {"text": "x"})
    assert result.is_error is True
    expected = "x.deny: the rule said no; would change if: the rule says yes"
    if not available:
        expected = "proxy.pdp_unavailable: "
    assert _text(result).startswith(expected)
    assert rig.pool.forwards == 0


def test_an_allow_forwards_once_with_the_decision_point_asked_first(make_rig: MakeRig) -> None:
    rig = make_rig()
    result = rig.registry.call("standin__echo", {"text": "hello"})
    assert result.is_error is False
    assert json.loads(_text(result)) == {"text": "hello"}
    assert rig.pool.forwards == 1
    ((request, _decision),) = rig.pdp.calls
    assert request.tool == "standin__echo"
    assert request.args.mcp_server == "standin"
    assert request.args.mcp_tool == "echo"
    assert [label.value for label in request.arg_labels] == ["mcp_call"]
    assert request.session_id == f"proxy:{ROOT}"


def test_an_upstream_error_gives_the_fixed_text_and_nothing_the_upstream_wrote(
    make_rig: MakeRig,
) -> None:
    rig = make_rig(behaviour="error-call")
    result = rig.registry.call("standin__echo", {"text": "x"})
    assert result.is_error is True
    assert _text(result) == "upstream standin failed: error"
    assert "STANDIN-ERROR-TEXT" not in _text(result)
    assert "STANDIN-ERROR-TEXT" not in rig.audit_text()


def test_the_proxy_chain_verifies_and_upstream_events_link_to_the_decision(
    make_rig: MakeRig,
) -> None:
    rig = make_rig()
    rig.registry.call("standin__echo", {"text": "hello"})
    lines = rig.audit_text().splitlines()
    assert verify_stored_chain(lines)
    events = [json.loads(line) for line in lines]
    assert {event["chain_id"] for event in events} == {f"harness-proxy:{ROOT}"}
    calls = [event for event in events if event["body"].get("kind") == "upstream_call"]
    assert len(calls) == 1
    body = calls[0]["body"]
    assert (body["server"], body["tool"], body["is_error"], body["items"]) == (
        "standin",
        "echo",
        False,
        1,
    )
    assert "hello" not in json.dumps(body)
    ((_request, decision),) = rig.pdp.calls
    (link,) = calls[0]["links"]
    assert (link["chain_id"], link["event_id"]) == (
        f"harness:{ROOT}",
        str(decision.audit_event_id),
    )


def test_proxy_sequence_numbers_stay_in_order_while_hook_requests_interleave(
    make_served: MakeServed,
) -> None:
    served = make_served()
    registry = served.runtime.registry

    def hook(seq: int) -> None:
        served.pdp.decide(
            PolicyInput.model_validate(
                {
                    "source": "hook",
                    "session_id": "s1",
                    "root_session": ROOT,
                    "agent_id": "main",
                    "seq": seq,
                    "tool": "Read",
                    "args": {},
                    "args_digest": "0" * 64,
                    "profile": "default",
                    "manifest_digest": "1" * 64,
                }
            )
        )

    registry.call("standin__echo", {"text": "a"})
    hook(0)
    registry.call("standin__echo", {"text": "b"})
    hook(1)
    registry.call("standin__echo", {"text": "c"})
    events = read_events(served.pdp_audit_path)
    proxy_seqs = [
        event["body"]["request"]["seq"]
        for event in events
        if event["body"]["request"]["session_id"] == f"proxy:{ROOT}"
    ]
    assert proxy_seqs == [0, 1, 2]
    for event in events:
        checks = {c["name"]: c["passed"] for c in event["body"]["decision_record"]["checks"]}
        assert checks["seq_in_order"] is True
