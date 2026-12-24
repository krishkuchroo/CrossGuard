"""The scripted model: one call per answer, in order, for the tool that was offered."""

from __future__ import annotations

import json
import subprocess
import urllib.request
from typing import TYPE_CHECKING, Any

from crossguard_harness.probe_session import ScriptedProbeRunner, probe_tools
from crossguard_harness.probes import ProbeLaunch, build_probe_plan
from crossguard_harness.profile import OS_FS
from crossguard_harness.scripted_model import (
    PLACEHOLDER_KEY,
    ScriptedModel,
    ToolCall,
    bash_call,
    call_id,
    next_block,
)

if TYPE_CHECKING:
    from conftest import ProfileFactory, Tree

BASH = [{"name": "Bash"}]


def _post(url: str, body: dict[str, Any], path: str = "/v1/messages?beta=true") -> bytes:
    request = urllib.request.Request(url + path, data=json.dumps(body).encode(), method="POST")
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request) as answer:
        return answer.read()


def _results(count: int) -> list[dict[str, Any]]:
    return [
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": str(n)}]}
        for n in range(count)
    ]


def test_the_calls_are_played_in_order_and_then_the_session_ends() -> None:
    calls = [bash_call("echo 1"), ToolCall("Read", {"file_path": "/x"})]
    tools = [{"name": "Bash"}, {"name": "Read"}]
    with ScriptedModel(calls) as model:
        answers = [
            json.loads(_post(model.url, {"messages": _results(n), "tools": tools}))
            for n in range(3)
        ]
    assert [a["stop_reason"] for a in answers] == ["tool_use", "tool_use", "end_turn"]
    assert answers[0]["content"][0]["input"]["command"] == "echo 1"
    assert answers[1]["content"][0]["name"] == "Read"
    assert answers[0]["content"][0]["id"] != answers[1]["content"][0]["id"]
    assert answers[2]["content"] == [{"type": "text", "text": "done"}]


def test_a_request_that_offers_no_tool_gets_text() -> None:
    assert next_block([bash_call("echo 1")], {"messages": [], "tools": []})["type"] == "text"
    assert next_block([bash_call("echo 1")], {"messages": "x", "tools": BASH})["type"] == "tool_use"


def test_a_tool_that_is_not_offered_is_still_called() -> None:
    block = next_block([ToolCall("WebFetch", {"url": "x"})], {"messages": [], "tools": BASH})
    assert (block["type"], block["name"], block["id"]) == ("tool_use", "WebFetch", call_id(0))


def test_a_streamed_answer_carries_the_arguments_as_one_delta() -> None:
    with ScriptedModel([bash_call('echo "é"')]) as model:
        raw = _post(model.url, {"messages": [], "tools": BASH, "stream": True}).decode()
    events = [json.loads(line[6:]) for line in raw.splitlines() if line.startswith("data: ")]
    assert events[0]["type"] == "message_start"
    assert events[-1]["type"] == "message_stop"
    assert json.loads(events[2]["delta"]["partial_json"])["command"] == 'echo "é"'


def test_the_environment_replaces_every_account_and_provider_setting() -> None:
    model = ScriptedModel([])
    env = model.environment(
        {
            "PATH": "/bin",
            "CLAUDE_CODE_OAUTH_TOKEN": "dummy-not-a-token",
            "ANTHROPIC_AUTH_TOKEN": "dummy-not-a-token",
            "CLAUDE_CODE_USE_BEDROCK": "1",
            "NO_PROXY": "example.com",
        }
    )
    assert "dummy-not-a-token" not in env.values()
    assert "CLAUDE_CODE_USE_BEDROCK" not in env
    assert env["ANTHROPIC_API_KEY"] == PLACEHOLDER_KEY
    assert env["ANTHROPIC_BASE_URL"] == model.url
    assert env["NO_PROXY"] == "127.0.0.1,example.com"
    assert env["PATH"] == "/bin"


def test_the_probe_runner_points_the_session_at_the_script(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    plan = build_probe_plan(
        profile_factory(), token="0" * 16, session_dir=tree.session_dir, fs=OS_FS
    )
    seen: dict[str, Any] = {}

    def fake(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.update(kwargs)
        body = {"messages": _results(1), "tools": BASH}
        seen["second"] = json.loads(_post(kwargs["env"]["ANTHROPIC_BASE_URL"], body))
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    launch = ProbeLaunch(
        claude_path="/x/claude",
        claude_version="2.1.353",
        settings_path="/x/settings.probe.json",
        mcp_config_path="/x/mcp.json",
        workspace=tree.workspace,
        env={"PATH": "/bin", "CLAUDE_CODE_OAUTH_TOKEN": "dummy-not-a-token"},
        tools=("Bash",),
    )
    observations = ScriptedProbeRunner(run=fake).run(plan, launch)
    assert probe_tools(launch.tools) == ("Bash",)
    assert seen["second"]["content"][0]["input"]["command"] == plan.probes[1].command
    assert "CLAUDE_CODE_OAUTH_TOKEN" not in seen["env"]
    assert all(item.status is None for item in observations.observations)
