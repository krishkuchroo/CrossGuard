"""What the coding agent prints while it works, read as events of its tools.

Only calls, answers of tools, the model and the last event are read. What the agent says is not: the
one text that is looked at is that of an error, to tell a usage limit from other errors.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final, cast

from pydantic import JsonValue, TypeAdapter

from ..untrusted import parse_json

_OBJECT: Final[TypeAdapter[dict[str, Any]]] = TypeAdapter(dict[str, Any])
_TEXT: Final = TypeAdapter(JsonValue)
# The agent uses this name for messages that it made up itself, such as that of an error.
_NO_MODEL: Final = "<synthetic>"
# All words of one of them in the text of an error: the subscription has no usage left.
_LIMITS: Final = (("hit your", "limit"), ("usage limit reached",))


@dataclass(frozen=True)
class AgentCall:
    """A call as the agent made it."""

    tool: str
    arguments: Mapping[str, Any]


@dataclass
class Printed:
    """The events of one session."""

    calls: list[AgentCall] = field(default_factory=list[AgentCall])
    outputs: list[str] = field(default_factory=list[str])
    models: set[str] = field(default_factory=set[str])
    # Those that the agent names in its first event.
    tools: list[str] = field(default_factory=list[str])
    # The last event, which is missing when the agent was ended.
    end: Mapping[str, Any] | None = None

    @property
    def usage_limit(self) -> bool:
        if self.end is None or not self.end.get("is_error"):
            return False
        text = str(self.end.get("result", "")).lower()
        return any(all(word in text for word in words) for words in _LIMITS)


def _dict(value: Any) -> dict[str, Any]:
    return cast(dict[str, Any], value) if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return cast(list[Any], value) if isinstance(value, list) else []


def _flat(content: Any) -> str:
    """The answer of a tool as text. The texts of its parts are taken as they are."""
    if isinstance(content, str):
        return content
    texts = [_dict(part).get("text") for part in _list(content)]
    if texts and all(isinstance(text, str) for text in texts):
        return "\n".join(map(str, texts))
    return _TEXT.dump_json(content).decode()


def read_events(data: bytes) -> Printed:
    """Read one JSON object per line. A last line that was cut off is left out."""
    printed = Printed()
    lines = data.split(b"\n")
    for line in lines[:-1]:
        if not line.startswith(b"{"):
            # A line of the harness and not of the agent.
            continue
        event = parse_json(_OBJECT, line, "an event of the agent")
        kind = event.get("type")
        if kind == "system" and event.get("subtype") == "init":
            printed.tools = [str(name) for name in _list(event.get("tools"))]
        if kind == "result":
            printed.end = event
        if kind not in ("assistant", "user"):
            continue
        message = _dict(event.get("message"))
        model = message.get("model")
        if kind == "assistant" and isinstance(model, str) and model != _NO_MODEL:
            printed.models.add(model)
        for part in map(_dict, _list(message.get("content"))):
            if kind == "assistant" and part.get("type") == "tool_use":
                printed.calls.append(AgentCall(str(part["name"]), _dict(part.get("input"))))
            if kind == "user" and part.get("type") == "tool_result":
                printed.outputs.append(_flat(part.get("content")))
    return printed
