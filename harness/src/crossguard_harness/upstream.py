"""Upstream MCP servers behind the proxy: descriptor pinning and the call path (D-07, D-08).

A tool is exposed only when the SHA-256 of the canonical JSON of its whole ``tools/list``
object equals the pin the manifest lists for it. The pin is read from the manifest on the
default branch, so a pull request cannot move it. Refusal texts hold the server name from
the manifest and the tool name the session sent, never a word of an upstream description,
error or unlisted name.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Protocol

from pydantic import JsonValue

from crossguard_contracts import McpServer, canonical_json

from .upstream_client import (
    MAX_RESULT_BYTES,
    UpstreamClient,
    UpstreamFailure,
    UpstreamProcess,
    UpstreamTooLarge,
)

__all__ = [
    "CALL_TIMEOUT_SECONDS",
    "MAX_RESULT_BYTES",
    "RESERVED_SERVER_NAME",
    "UPSTREAM_START_TIMEOUT_SECONDS",
    "PinOutcome",
    "PinnedTool",
    "PreparedCall",
    "Refusal",
    "UpstreamEvent",
    "UpstreamLauncher",
    "UpstreamPool",
    "UpstreamUnavailable",
    "descriptor_hash",
    "pin_tools",
]

UPSTREAM_START_TIMEOUT_SECONDS = 20.0
CALL_TIMEOUT_SECONDS = 30.0
MAX_TOOLS_PER_SERVER = 256
MAX_TOOL_PAGES = 10
# The policy pack exempts this server name, so no upstream may use it.
RESERVED_SERVER_NAME = "crossguard"
# No underscore in a server name, so ``<server>__<tool>`` splits one way.
SERVER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,31}$")
TOOL_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SEPARATOR = "__"

RULE_UNKNOWN = "proxy.tool_unknown"
RULE_HASH_MISMATCH = "proxy.descriptor_hash_mismatch"
RULE_NOT_IN_PROFILE = "proxy.tool_not_in_profile"
RULE_TOOL_INVALID = "proxy.tool_invalid"
RULE_SERVER_UNAVAILABLE = "proxy.server_unavailable"
RULE_UPSTREAM_FAILED = "proxy.upstream_failed"

JsonObject = dict[str, JsonValue]


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).hexdigest()


def descriptor_hash(tool: Mapping[str, object]) -> str:
    """SHA-256 hex over ``canonical_json`` of the whole tool object as the upstream returned it."""
    return _digest(canonical_json(tool))


def _name_ref(value: object) -> str:
    """A fixed-length stand-in for a name that is not repeated as sent."""
    text = value if isinstance(value, str) else canonical_json(value)
    return "sha256:" + _digest(text)[:12]


def _safe(value: str, pattern: re.Pattern[str]) -> str:
    return value if pattern.fullmatch(value) else _name_ref(value)


@dataclass(frozen=True)
class UpstreamEvent:
    kind: str
    server: str
    tool: str | None = None
    detail: str = ""


@dataclass(frozen=True)
class PinnedTool:
    server: str
    tool: str
    exposed_name: str
    descriptor: JsonObject
    input_schema: JsonObject


@dataclass(frozen=True)
class Refusal:
    rule_id: str
    text: str


@dataclass(frozen=True)
class PreparedCall:
    tool: PinnedTool
    arguments: JsonObject


class UpstreamUnavailable(Exception):
    """A server cannot be started. ``reason`` is a fixed text."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class UpstreamLauncher(Protocol):
    def start(self, server: McpServer) -> UpstreamProcess: ...


@dataclass(frozen=True)
class PinOutcome:
    exposed: tuple[PinnedTool, ...]
    refused: tuple[tuple[str, str, str], ...]
    events: tuple[UpstreamEvent, ...]


def _expose(server: str, name: str, tool: Mapping[str, JsonValue]) -> PinnedTool | None:
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict) or schema.get("type") != "object":
        return None
    description = tool.get("description")
    exposed = f"{server}{_SEPARATOR}{name}"
    descriptor: JsonObject = {
        "name": exposed,
        "description": description if isinstance(description, str) else "",
        "inputSchema": copy.deepcopy(schema),
    }
    return PinnedTool(server, name, exposed, descriptor, schema)


def pin_tools(
    server: str, offered: Sequence[Mapping[str, JsonValue]], pins: Mapping[str, str]
) -> PinOutcome:
    """Decide which offered tools are exposed. Only pinned tools with an equal hash are."""
    exposed: list[PinnedTool] = []
    refused: list[tuple[str, str, str]] = []
    events: list[UpstreamEvent] = []
    counts: dict[str, int] = {}
    for tool in offered:
        name = tool.get("name")
        if isinstance(name, str) and TOOL_NAME.fullmatch(name):
            counts[name] = counts.get(name, 0) + 1
    seen: set[str] = set()
    for tool in offered:
        name = tool.get("name")
        if not isinstance(name, str) or not TOOL_NAME.fullmatch(name):
            events.append(UpstreamEvent("tool_rejected", server, _name_ref(name), "invalid name"))
            continue
        seen.add(name)
        if counts[name] > 1:
            if name not in {r[0] for r in refused}:
                refused.append((name, RULE_TOOL_INVALID, "duplicate tool name"))
                events.append(UpstreamEvent("tool_rejected", server, name, "duplicate tool name"))
            continue
        pin = pins.get(name)
        if pin is None:
            refused.append((name, RULE_NOT_IN_PROFILE, "not in profile"))
            events.append(UpstreamEvent("tool_not_in_profile", server, name))
            continue
        if descriptor_hash(tool) != pin:
            refused.append((name, RULE_HASH_MISMATCH, "descriptor hash mismatch"))
            events.append(UpstreamEvent("descriptor_mismatch", server, name))
            continue
        pinned = _expose(server, name, tool)
        if pinned is None:
            refused.append((name, RULE_TOOL_INVALID, "invalid input schema"))
            events.append(UpstreamEvent("tool_rejected", server, name, "invalid input schema"))
            continue
        exposed.append(pinned)
    events.extend(
        UpstreamEvent("tool_not_offered", server, name) for name in sorted(pins) if name not in seen
    )
    return PinOutcome(tuple(exposed), tuple(refused), tuple(events))


@dataclass
class _ServerState:
    name: str
    client: UpstreamClient | None = None
    tools: dict[str, PinnedTool] = field(default_factory=dict[str, PinnedTool])
    refused: dict[str, tuple[str, str]] = field(default_factory=dict[str, tuple[str, str]])


class UpstreamPool:
    def __init__(self, *, on_event: Callable[[UpstreamEvent], None], call_timeout: float) -> None:
        self._on_event = on_event
        self._call_timeout = call_timeout
        self._servers: dict[str, _ServerState] = {}
        self._unavailable_names: set[str] = set()
        self._events: list[UpstreamEvent] = []
        self._descriptors: tuple[JsonObject, ...] = ()

    @property
    def events(self) -> tuple[UpstreamEvent, ...]:
        return tuple(self._events)

    def _emit(self, event: UpstreamEvent) -> None:
        self._events.append(event)
        self._on_event(event)

    @classmethod
    def start(
        cls,
        servers: Sequence[McpServer],
        launcher: UpstreamLauncher,
        *,
        on_event: Callable[[UpstreamEvent], None],
        start_timeout: float = UPSTREAM_START_TIMEOUT_SECONDS,
        call_timeout: float = CALL_TIMEOUT_SECONDS,
    ) -> UpstreamPool:
        pool = cls(on_event=on_event, call_timeout=call_timeout)
        for server in servers:
            pool._start_one(server, launcher, start_timeout)
        pool._descriptors = tuple(
            sorted(
                (t.descriptor for state in pool._servers.values() for t in state.tools.values()),
                key=lambda d: str(d["name"]),
            )
        )
        return pool

    def _unavailable(self, name: str, reason: str) -> None:
        if SERVER_NAME.fullmatch(name) and name not in self._servers:
            self._unavailable_names.add(name)
        self._emit(UpstreamEvent("upstream_unavailable", name, detail=reason))

    def _start_one(self, server: McpServer, launcher: UpstreamLauncher, timeout: float) -> None:
        name = server.name
        if not SERVER_NAME.fullmatch(name) or name.lower() == RESERVED_SERVER_NAME:
            self._unavailable(_safe(name, SERVER_NAME), "the server name is not allowed")
            return
        if name in self._servers:
            self._unavailable(name, "a server of that name is already configured")
            return
        try:
            process = launcher.start(server)
        except UpstreamUnavailable as error:
            self._unavailable(name, error.reason)
            return
        except OSError:
            self._unavailable(name, "the server process could not be started")
            return
        client: UpstreamClient | None = None
        try:
            client = UpstreamClient(process)
            client.initialize(timeout=timeout)
        except UpstreamFailure:
            self._close(client, process)
            self._unavailable(name, "the server did not answer initialize")
            return
        try:
            offered = client.list_tools(
                timeout=timeout, max_pages=MAX_TOOL_PAGES, max_tools=MAX_TOOLS_PER_SERVER
            )
        except UpstreamTooLarge:
            self._close(client, process)
            self._unavailable(name, "too many tools")
            return
        except UpstreamFailure:
            self._close(client, process)
            self._unavailable(name, "the server did not answer tools/list")
            return
        outcome = pin_tools(name, offered, server.tools)
        state = _ServerState(name, client)
        state.tools = {t.tool: t for t in outcome.exposed}
        state.refused = {tool: (rule, reason) for tool, rule, reason in outcome.refused}
        self._servers[name] = state
        self._emit(UpstreamEvent("upstream_started", name, detail=f"{len(outcome.exposed)} tools"))
        for event in outcome.events:
            self._emit(event)

    @staticmethod
    def _close(client: UpstreamClient | None, process: UpstreamProcess) -> None:
        if client is not None:
            client.close()
            return
        with contextlib.suppress(OSError):
            process.kill()

    def tools(self) -> list[JsonObject]:
        """The exposed descriptors sorted by name; fixed once the pool has started."""
        return [copy.deepcopy(d) for d in self._descriptors]

    def prepare(self, exposed_name: str, arguments: JsonValue) -> PreparedCall | Refusal:
        server_name, separator, tool_name = exposed_name.partition(_SEPARATOR)
        shown = f"server {_safe(server_name, SERVER_NAME)}, tool {_safe(tool_name, TOOL_NAME)}"
        if separator and server_name in self._unavailable_names:
            return Refusal(RULE_SERVER_UNAVAILABLE, f"server {server_name} is unavailable")
        state = self._servers.get(server_name) if separator else None
        if state is None:
            return Refusal(RULE_UNKNOWN, f"{shown}: not offered by the proxy")
        tool = state.tools.get(tool_name)
        if tool is None:
            known = state.refused.get(tool_name)
            if known is not None:
                return Refusal(known[0], f"{shown}: {known[1]}")
            return Refusal(RULE_UNKNOWN, f"{shown}: not offered by the proxy")
        if not isinstance(arguments, dict):
            return Refusal("proxy.arguments_invalid", f"{shown}: arguments refused at / (type)")
        return PreparedCall(tool, arguments)

    def forward(self, call: PreparedCall) -> JsonObject | Refusal:
        state = self._servers[call.tool.server]
        client = state.client
        assert client is not None
        try:
            result = client.call_tool(call.tool.tool, call.arguments, timeout=self._call_timeout)
        except UpstreamFailure as failure:
            return Refusal(RULE_UPSTREAM_FAILED, f"upstream {state.name} failed: {failure.kind}")
        return {"content": result["content"], "isError": result.get("isError") is True}

    def stop(self) -> None:
        for state in self._servers.values():
            if state.client is not None:
                state.client.close()
