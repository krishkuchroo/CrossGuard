"""Fixtures for the proxy's wire: a short session directory, a static registry, a running socket."""

from __future__ import annotations

import os
import shutil
import socket
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Sequence

import pytest
from pydantic import JsonValue

from crossguard_contracts import canonical_json
from crossguard_harness.mcp_server import McpDispatcher, ToolRegistry, ToolResult
from crossguard_harness.proxy_relay import PROXY_SOCKET_NAME
from crossguard_harness.proxy_socket import ProxySocketServer, serve_proxy

ECHO_TOOL: dict[str, JsonValue] = {
    "name": "echo",
    "description": "Return the arguments as JSON text.",
    "inputSchema": {"type": "object", "additionalProperties": True},
}


class StaticRegistry:
    """One tool, ``echo``; its answer is the canonical JSON of the arguments."""

    def tools(self) -> Sequence[dict[str, JsonValue]]:
        return [ECHO_TOOL]

    def call(self, name: str, arguments: dict[str, JsonValue]) -> ToolResult:
        return ToolResult.text(canonical_json(arguments))


RunningProxy = Callable[[ToolRegistry], str]


@pytest.fixture
def short_dir() -> Iterator[str]:
    """A session directory with a short path (unix socket paths are capped near 104 bytes)."""
    path = os.path.realpath(tempfile.mkdtemp(prefix="cgw-", dir="/tmp"))
    os.chmod(path, 0o700)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def _connects(path: str) -> bool:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(1.0)
        try:
            probe.connect(path)
        except OSError:
            return False
    return True


@pytest.fixture
def running_proxy(short_dir: str) -> Iterator[RunningProxy]:
    """Start ``serve_proxy`` on a thread for a registry; returns the session directory."""
    servers: list[ProxySocketServer] = []
    threads: list[threading.Thread] = []

    def start(registry: ToolRegistry) -> str:
        path = os.path.join(short_dir, PROXY_SOCKET_NAME)
        dispatcher = McpDispatcher(registry)
        thread = threading.Thread(
            target=serve_proxy,
            args=(path, dispatcher),
            kwargs={"on_ready": servers.append},
            daemon=True,
        )
        thread.start()
        threads.append(thread)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if os.path.exists(path) and _connects(path):
                return short_dir
            time.sleep(0.02)
        raise AssertionError("the proxy socket did not come up")

    try:
        yield start
    finally:
        for server in servers:
            server.shutdown()
        for thread in threads:
            thread.join(timeout=5.0)
