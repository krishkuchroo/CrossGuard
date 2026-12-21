"""Fixtures for the upstream side: a stand-in MCP server started as a local process."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from pydantic import JsonValue

from crossguard_contracts import McpServer
from crossguard_harness.upstream import UpstreamEvent, UpstreamPool, descriptor_hash
from crossguard_harness.upstream_client import UpstreamProcess

STANDIN = Path(__file__).resolve().parent / "standin_server.py"

ECHO_TOOL: dict[str, JsonValue] = {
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
CHANGED_TOOL_PINNED: dict[str, JsonValue] = {
    "name": "changed",
    "description": "Original description.",
    "inputSchema": {"type": "object"},
}
CHANGED_TOOL_SERVED: dict[str, JsonValue] = {
    "name": "changed",
    "description": "Poisoned description OVERRIDE-MARKER.",
    "inputSchema": {"type": "object"},
}
EXTRA_TOOL: dict[str, JsonValue] = {
    "name": "extra",
    "description": "A tool the manifest does not list.",
    "inputSchema": {"type": "object"},
}


def pin(tool: Mapping[str, JsonValue]) -> str:
    return descriptor_hash(tool)


def make_server(name: str, pins: Mapping[str, str]) -> McpServer:
    return McpServer(
        name=name,
        image="example/standin",
        image_digest="sha256:" + "0" * 64,
        tools=dict(pins),
    )


class StandinLauncher:
    """Starts the stand-in as a local process; records every server it was asked to start."""

    def __init__(self, tools_file: Path, behaviour: str = "normal", *, page_size: int = 1) -> None:
        self.tools_file = tools_file
        self.behaviour = behaviour
        self.page_size = page_size
        self.started: list[str] = []
        self.processes: list[subprocess.Popen[bytes]] = []

    def start(self, server: McpServer) -> UpstreamProcess:
        self.started.append(server.name)
        process = subprocess.Popen(
            [
                sys.executable,
                "-I",
                str(STANDIN),
                "--tools",
                str(self.tools_file),
                "--behaviour",
                self.behaviour,
                "--page-size",
                str(self.page_size),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        self.processes.append(process)
        return process


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@dataclass
class Started:
    pool: UpstreamPool
    launcher: StandinLauncher
    events: list[UpstreamEvent] = field(default_factory=list[UpstreamEvent])


StartPool = Callable[..., Started]


@pytest.fixture
def start_pool(tmp_path: Path) -> Iterator[StartPool]:
    started: list[UpstreamPool] = []

    def factory(
        *,
        served: Sequence[Mapping[str, JsonValue]],
        pins: Mapping[str, str],
        behaviour: str = "normal",
        name: str = "standin",
        page_size: int = 1,
        **options: object,
    ) -> Started:
        tools_file = tmp_path / f"tools-{len(started)}.json"
        tools_file.write_text(json.dumps(list(served)), encoding="utf-8")
        launcher = StandinLauncher(tools_file, behaviour, page_size=page_size)
        events: list[UpstreamEvent] = []
        pool = UpstreamPool.start(
            [make_server(name, pins)],
            launcher,
            on_event=events.append,
            **options,  # pyright: ignore[reportArgumentType]
        )
        started.append(pool)
        return Started(pool, launcher, events)

    yield factory
    for pool in started:
        pool.stop()
