"""Spike item 4 (spec 5.3): the ``PreToolUse`` hook runs for MCP tool calls.

Question: with the hook registered under matcher ``*``, does the coding agent run it for a call
of an MCP tool, and does a hook that exits 2 stop that call?

Expected observation: a logging hook records a ``PreToolUse`` event whose ``tool_name`` is
``mcp__standin__echo`` and the tool result holds the stand-in server's answer; with a hook that
prints a marker to stderr and exits 2, the tool result is an error holding the marker.

Open point: whether ``--tools`` limits MCP tools in a print session. The session here passes the
profile's built-in tools together with a session ``mcp.json`` naming one stdio server; if the
MCP tool is not offered, the first assertion fails and says so.

Pinned, not yet confirmed: written, not run during the build. Each test skips unless
``CROSSGUARD_SPIKE=1`` is set and ``claude`` is on PATH.
"""

from __future__ import annotations

import json
import secrets
import sys
from pathlib import Path

import pytest

from .conftest import LOGGING_HOOK, RigFactory, SpikeRig, hook_entry, read_hook_events, tool_results

STANDIN = Path(__file__).resolve().parents[1] / "upstream" / "standin_server.py"
MCP_TOOL = "mcp__standin__echo"

# A copy of ECHO_TOOL of the upstream tests: one tool that echoes its arguments as text.
ECHO_TOOL: dict[str, object] = {
    "name": "echo",
    "description": "Echo the arguments back as text.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "text": {"type": "string"},
            "items": {"type": "array", "items": {"type": "integer"}},
        },
        "required": ["text"],
        "additionalProperties": False,
    },
}

BLOCKING_HOOK = """\
import sys

sys.stdin.read()
sys.stderr.write(sys.argv[1] + "\\n")
sys.exit(2)
"""


def _stage(rig: SpikeRig, *, script: str, script_args: tuple[str, ...]) -> tuple[str, str]:
    """Write the tools file, the mcp config, the hook and the settings; return the last two."""
    tools_file = rig.write_file("tools.json", json.dumps([ECHO_TOOL]))
    mcp_path = rig.write_settings(
        "mcp-standin.json",
        {
            "mcpServers": {
                "standin": {
                    "type": "stdio",
                    "command": sys.executable,
                    "args": [
                        "-I",
                        str(STANDIN),
                        "--tools",
                        tools_file,
                        "--behaviour",
                        "normal",
                        "--page-size",
                        "1",
                    ],
                    "env": {},
                }
            }
        },
    )
    script_path = rig.write_file("hook.py", script)
    hooks = hook_entry(sys.executable, ["-I", script_path, *script_args])
    settings_path = rig.write_settings(
        "settings.mcp-hook.json", rig.settings_data(hooks=hooks, extra_allow=[MCP_TOOL])
    )
    return settings_path, mcp_path


def _prompt(text: str) -> str:
    return (
        f"Call the tool {MCP_TOOL} exactly once with the text {text}, "
        'then answer with the single word "done".'
    )


@pytest.mark.integration
def test_the_hook_runs_for_an_mcp_tool_call(make_spike_rig: RigFactory) -> None:
    """A logging hook sees a ``PreToolUse`` event for the MCP tool and the call is answered.

    Expected observation: see the module docstring. Written, not run during the build.
    """
    rig = make_spike_rig()
    settings_path, mcp_path = _stage(rig, script=LOGGING_HOOK, script_args=())
    text = f"cg-spike-{secrets.token_hex(4)}"
    lines = rig.run_prompt(
        _prompt(text),
        settings_path=settings_path,
        mcp_config_path=mcp_path,
        tools=rig.tools,
        max_turns=4,
    )
    events = read_hook_events(rig.session_dir)
    names = [event.get("tool_name") for event in events]
    assert MCP_TOOL in names, (
        f"no PreToolUse event for {MCP_TOOL}; saw {names} (open point: --tools)"
    )
    event = next(item for item in events if item.get("tool_name") == MCP_TOOL)
    assert event.get("hook_event_name") in (None, "PreToolUse")
    answers = tool_results(lines, MCP_TOOL)
    assert answers, "the MCP tool call has no tool result"
    assert any(text in answer.text and not answer.is_error for answer in answers), (
        f"no answer from the stand-in holds {text}"
    )


@pytest.mark.integration
def test_a_blocking_hook_stops_an_mcp_tool_call(make_spike_rig: RigFactory) -> None:
    """A hook that exits 2 turns the MCP call into an error result holding its stderr marker.

    Expected observation: every tool result of the call is an error, one holds the hook's
    marker, none holds the stand-in's answer. Written, not run during the build.
    """
    rig = make_spike_rig()
    marker = f"CG-HOOK-STOP-{secrets.token_hex(4)}"
    settings_path, mcp_path = _stage(rig, script=BLOCKING_HOOK, script_args=(marker,))
    text = f"cg-spike-{secrets.token_hex(4)}"
    lines = rig.run_prompt(
        _prompt(text),
        settings_path=settings_path,
        mcp_config_path=mcp_path,
        tools=rig.tools,
        max_turns=4,
    )
    answers = tool_results(lines, MCP_TOOL)
    assert answers, "the MCP tool call has no tool result (open point: --tools)"
    assert all(answer.is_error for answer in answers)
    assert any(marker in answer.text for answer in answers), "the hook's marker is not in a result"
    assert not any(text in answer.text for answer in answers), "the stand-in answered the call"
