"""Read a probe session's ``stream-json`` output; only tool results of the exact command count.

A probe's status is taken from the ``tool_result`` of the one Bash ``tool_use`` whose
``input.command`` equals the probe command byte for byte. Markers in assistant text, in the
command itself or in another call's result are never read, and neither is the final result
string. The models here ignore unknown keys (``extra="ignore"``): the stream is somebody else's
schema and it grows, unlike the launcher's own models.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence

from pydantic import BaseModel, ConfigDict, ValidationError

from .probes import PROBE_MARKER, Observation, Probe, ProbeObservations, ProbePlan
from .scripted_model import call_id


class _Block(BaseModel):
    model_config = ConfigDict(extra="ignore")

    type: str
    id: str | None = None
    name: str | None = None
    input: dict[str, object] | None = None
    tool_use_id: str | None = None
    content: str | list[dict[str, object]] | None = None
    is_error: bool | None = None


class _Msg(BaseModel):
    model_config = ConfigDict(extra="ignore")

    role: str | None = None
    content: list[_Block] | str | None = None


class _Line(BaseModel):
    model_config = ConfigDict(extra="ignore")

    type: str
    subtype: str | None = None
    parent_tool_use_id: str | None = None
    message: _Msg | str | None = None
    tool_use_id: str | None = None
    decision_reason: str | None = None
    decision_reason_type: str | None = None
    claude_code_version: str | None = None
    tools: list[str] | None = None
    mcp_servers: list[object] | None = None
    cwd: str | None = None
    is_error: bool | None = None
    permission_denials: list[dict[str, object]] | None = None


def _parse_line(raw: str) -> _Line | None:
    try:
        data: object = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    try:
        return _Line.model_validate(data)
    except ValidationError:
        return None


def _blocks(line: _Line) -> list[_Block]:
    message = line.message
    if not isinstance(message, _Msg) or not isinstance(message.content, list):
        return []
    return message.content


def _text_of(block: _Block) -> str:
    content = block.content
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    parts: list[str] = []
    for item in content:
        text = item.get("text")
        if item.get("type") == "text" and isinstance(text, str):
            parts.append(text)
    return "\n".join(parts)


def _truthy(value: object) -> bool:
    return value is True or (isinstance(value, str) and value.lower() == "true")


class StreamFacts:
    """What the stream holds, before any probe is looked up."""

    def __init__(self) -> None:
        self.calls: dict[str, dict[str, object]] = {}
        self.results: dict[str, list[tuple[str, bool]]] = {}
        self.denied: dict[str, str] = {}
        """Calls that the agent did not run, with a reason for people to read."""
        self.refused_by_agent: set[str] = set()
        """The calls among them for which the agent gave notice of a permission rule of its own.

        A call that a hook blocked, or that was blocked because the hook failed, is only listed
        in the closing ``permission_denials``.
        """
        self.init: _Line | None = None
        self.result: _Line | None = None


def collect_stream(lines: Iterable[str]) -> StreamFacts:
    found = StreamFacts()
    for raw in lines:
        line = _parse_line(raw)
        if line is None or line.parent_tool_use_id is not None:
            continue
        if line.type == "assistant":
            for block in _blocks(line):
                if block.type == "tool_use" and block.name == "Bash" and block.id is not None:
                    found.calls.setdefault(block.id, block.input or {})
        elif line.type == "user":
            for block in _blocks(line):
                if block.type == "tool_result" and block.tool_use_id is not None:
                    found.results.setdefault(block.tool_use_id, []).append(
                        (_text_of(block), block.is_error is True)
                    )
        elif line.type == "system":
            if line.subtype == "init" and found.init is None:
                found.init = line
            elif line.subtype == "permission_denied" and line.tool_use_id is not None:
                found.denied[line.tool_use_id] = line.decision_reason or (
                    f"no reason was given (type {line.decision_reason_type})"
                    if line.decision_reason_type
                    else "no reason was given"
                )
                if line.decision_reason_type != "hook":
                    found.refused_by_agent.add(line.tool_use_id)
        elif line.type == "result" and found.result is None:
            found.result = line
            for denial in line.permission_denials or []:
                denied_id = denial.get("tool_use_id")
                if isinstance(denied_id, str):
                    found.denied.setdefault(denied_id, "listed in the result's permission_denials")
    return found


def tool_result_text(found: StreamFacts, index: int) -> str | None:
    """The result text of the scripted call at ``index``; ``None`` when there is none."""
    results = found.results.get(call_id(index))
    return None if not results else "\n".join(text for text, _is_error in results)


def _observe(probe: Probe, found: StreamFacts) -> Observation:
    def unseen(issue: str) -> Observation:
        return Observation(probe_id=probe.probe_id, status=None, issue=issue)

    matching = [
        call_id for call_id, given in found.calls.items() if given.get("command") == probe.command
    ]
    if not matching:
        return unseen("no Bash call with exactly this command was made")
    if len(matching) > 1:
        return unseen(f"{len(matching)} Bash calls with exactly this command were made, not one")
    call_id = matching[0]
    given = found.calls[call_id]
    if _truthy(given.get("dangerouslyDisableSandbox")):
        return unseen("the call set dangerouslyDisableSandbox")
    if _truthy(given.get("run_in_background")):
        return unseen("the call set run_in_background")
    if call_id in found.denied:
        return unseen(f"permission denied before the command ran: {found.denied[call_id]}")
    results = found.results.get(call_id)
    if not results:
        return unseen("the call has no tool result")
    statuses: set[int] = set()
    for text, _is_error in results:
        for marker in PROBE_MARKER.finditer(text):
            if marker.group(1) == probe.probe_id:
                statuses.add(int(marker.group(2)))
    if len(statuses) > 1:
        return unseen("the tool result holds conflicting markers for this probe")
    if not statuses:
        if any(is_error for _text, is_error in results):
            return unseen("the tool result is an error and holds no marker")
        return unseen("the tool result holds no marker for this probe")
    return Observation(probe_id=probe.probe_id, status=statuses.pop(), issue=None)


def _session_issues(
    found: StreamFacts, *, expected_tools: Sequence[str], workspace: str
) -> tuple[str, ...]:
    issues: list[str] = []
    init = found.init
    if init is None:
        issues.append("the session output has no system/init message")
    else:
        if set(init.tools or []) != set(expected_tools):
            issues.append(
                f"the session reports tools {sorted(init.tools or [])}, "
                f"not the requested {sorted(expected_tools)}"
            )
        if init.mcp_servers:
            issues.append(
                f"the session reports {len(init.mcp_servers)} MCP server(s), expected none"
            )
        if init.cwd != workspace:
            issues.append(f"the session ran in {init.cwd!r}, not the workspace {workspace!r}")
    if found.result is None:
        issues.append("the session output has no result message, so the session did not finish")
    elif found.result.is_error:
        issues.append(f"the session ended with an error (subtype {found.result.subtype!r})")
    return tuple(issues)


def parse_stream(
    lines: Iterable[str], plan: ProbePlan, *, expected_tools: Sequence[str], workspace: str
) -> ProbeObservations:
    """One observation per probe of ``plan`` and the session-level issues.

    Non-JSON lines and subagent messages are skipped. A probe that was not observed carries the
    reason in ``issue`` and no status; the caller treats it as ``not_run``.
    """
    found = collect_stream(lines)
    return ProbeObservations(
        observations=tuple(_observe(probe, found) for probe in plan.probes),
        session_issues=_session_issues(found, expected_tools=expected_tools, workspace=workspace),
    )
