"""Fixtures for the assembled proxy: a real policy decision point class with a fake engine, a
stand-in upstream, a served proxy socket and the relay as a child process."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import JsonValue

from crossguard_contracts import McpServer, PolicyMode, PolicyOutcome
from crossguard_harness.audit_sink import AUDIT_LOG_NAME, SessionAuditSink
from crossguard_harness.git_ops import SCAN_CLEAN, ScanOutcome
from crossguard_harness.github_api import IssueText, PullRequestRef
from crossguard_harness.pdp import PdpServer, PolicyDecisionPoint
from crossguard_harness.pdp_config import PdpConfig
from crossguard_harness.policy_engine import EngineVerdict, ProfileFacts
from crossguard_harness.proxy import ProxyRuntime, build_proxy
from crossguard_harness.proxy_config import ProxyConfig
from crossguard_harness.proxy_relay import PROXY_SOCKET_NAME
from crossguard_harness.proxy_socket import ProxySocketServer, serve_proxy
from crossguard_harness.taint_store import TaintStore
from crossguard_harness.upstream import descriptor_hash
from crossguard_harness.upstream_client import UpstreamProcess

STANDIN = Path(__file__).resolve().parents[1] / "upstream" / "standin_server.py"
PDP_SOCKET_NAME = "pdp.sock"
ROOT = "a" * 32
FIXED_TIME = datetime(2026, 1, 1, tzinfo=UTC)
FAKE_RULE = "fake.rule"
PROTOCOL_VERSION = "2025-06-18"

ECHO_TOOL: dict[str, JsonValue] = {
    "name": "echo",
    "description": "Echo the arguments back as text.",
    "inputSchema": {
        "type": "object",
        "properties": {"text": {"type": "string"}},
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


def pins() -> dict[str, str]:
    return {"echo": descriptor_hash(ECHO_TOOL), "changed": descriptor_hash(CHANGED_TOOL_PINNED)}


def standin_server(name: str = "standin") -> McpServer:
    return McpServer(
        name=name,
        image="example/standin",
        image_digest="sha256:" + "0" * 64,
        tools=pins(),
    )


def allow_verdict() -> EngineVerdict:
    return EngineVerdict(
        decision=PolicyOutcome.ALLOW,
        rule_id=FAKE_RULE,
        reason="the fake engine answered",
        would_change_if="the fake engine answered differently",
    )


@dataclass
class AllowEngine:
    """Answers allow for every document and keeps them."""

    verdict: EngineVerdict = field(default_factory=allow_verdict)
    documents: list[Mapping[str, object]] = field(default_factory=list[Mapping[str, object]])

    def evaluate(self, document: Mapping[str, object]) -> EngineVerdict:
        self.documents.append(document)
        return self.verdict


class StandinLauncher:
    """Starts the stand-in MCP server as a local process in place of a container."""

    def __init__(self, tools_file: Path, behaviour: str = "normal") -> None:
        self.tools_file = tools_file
        self.behaviour = behaviour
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
                "1",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        self.processes.append(process)
        return process


class FakeScanner:
    def __init__(self) -> None:
        self.patches: list[bytes] = []

    def scan(self, patch: bytes) -> ScanOutcome:
        self.patches.append(patch)
        return ScanOutcome(True, SCAN_CLEAN)


class FakeGitHubApi:
    def create_pull_request(
        self, repository: str, *, title: str, body: str, head: str, base: str
    ) -> PullRequestRef:
        return PullRequestRef(1, "https://github.com/o/r/pull/1")

    def get_issue(self, repository: str, number: int) -> IssueText:
        return IssueText("title", "body", "open")


@pytest.fixture
def proxy_dir() -> Iterator[str]:
    """A session directory with a short path (0700), directly under /tmp."""
    path = os.path.realpath(tempfile.mkdtemp(prefix="cgp-", dir="/tmp"))
    os.chmod(path, 0o700)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def read_events(path: str) -> list[dict[str, Any]]:
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


@dataclass
class Served:
    """A running proxy: the session directory, the PDP pieces and the relay helper."""

    session_dir: str
    pdp: PolicyDecisionPoint
    engine: AllowEngine
    runtime: ProxyRuntime
    config: ProxyConfig
    launcher: StandinLauncher
    children: list[subprocess.Popen[bytes]]

    @property
    def pdp_audit_path(self) -> str:
        return os.path.join(self.session_dir, AUDIT_LOG_NAME)

    @property
    def taint_path(self) -> str:
        return os.path.join(self.session_dir, "taint.jsonl")

    def relay(self) -> Relay:
        child = subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-m",
                "crossguard_harness.proxy_relay",
                "--session-dir",
                self.session_dir,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"PATH": os.defpath},
        )
        self.children.append(child)
        return Relay(child)


class Relay:
    """Exchanges JSON-RPC lines with the relay child."""

    def __init__(self, child: subprocess.Popen[bytes]) -> None:
        self._child = child
        self._next_id = 0

    def request(self, method: str, params: dict[str, object] | None = None) -> dict[str, Any]:
        self._next_id += 1
        message: dict[str, object] = {"jsonrpc": "2.0", "id": self._next_id, "method": method}
        if params is not None:
            message["params"] = params
        assert self._child.stdin is not None and self._child.stdout is not None
        self._child.stdin.write(json.dumps(message).encode("utf-8") + b"\n")
        self._child.stdin.flush()
        line = self._child.stdout.readline()
        assert line, "the relay closed without an answer"
        answer: dict[str, Any] = json.loads(line)
        assert answer["id"] == self._next_id
        return answer

    def initialize(self) -> dict[str, Any]:
        return self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0"},
            },
        )

    def call(self, name: str, arguments: dict[str, object]) -> dict[str, Any]:
        answer = self.request("tools/call", {"name": name, "arguments": arguments})
        result: dict[str, Any] = answer["result"]
        return result

    def tool_names(self) -> list[str]:
        answer = self.request("tools/list")
        return [tool["name"] for tool in answer["result"]["tools"]]

    def close(self) -> None:
        if self._child.stdin is not None:
            self._child.stdin.close()
        try:
            self._child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._child.kill()
            self._child.wait()


MakeServed = Callable[..., Served]


def _connects(path: str) -> bool:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(1.0)
        try:
            probe.connect(path)
        except OSError:
            return False
    return True


@pytest.fixture
def make_served(proxy_dir: str, real_tmp: Path) -> Iterator[MakeServed]:
    """Start the PDP class (fake engine) and the proxy over one short session directory."""
    pdp_servers: list[PdpServer] = []
    proxy_servers: list[ProxySocketServer] = []
    threads: list[threading.Thread] = []
    runtimes: list[ProxyRuntime] = []
    children: list[subprocess.Popen[bytes]] = []
    launchers: list[StandinLauncher] = []

    def make(
        *,
        served: list[dict[str, JsonValue]] | None = None,
        behaviour: str = "normal",
        servers: tuple[McpServer, ...] | None = None,
    ) -> Served:
        workspace = real_tmp / "ws"
        workspace.mkdir(exist_ok=True)
        facts = ProfileFacts(
            push_remotes=("origin",),
            protected_branches=("main",),
            pr_base_repositories=("example-org/acme-ledger",),
            egress_allowlist=(),
            mcp_servers={"standin": ("echo", "changed")},
        )
        pdp_config = PdpConfig(
            config_version=1,
            session_dir=proxy_dir,
            workspace_root=str(workspace),
            root_session=ROOT,
            profile="default",
            manifest_digest="1" * 64,
            mode=PolicyMode.ENFORCE,
            headless=False,
            policy_dir="/policy",
            policy_bundle_version="0.0.0+sha256.000000000000",
            opa_path="/opa",
            secret_paths=(".env",),
            protected_files=("pyproject.toml",),
            profile_facts=facts,
        )
        engine = AllowEngine()
        pdp = PolicyDecisionPoint(
            pdp_config,
            engine=engine,
            taint=TaintStore.open(proxy_dir, ROOT, clock=lambda: FIXED_TIME),
            sink=SessionAuditSink.open(os.path.join(proxy_dir, AUDIT_LOG_NAME)),
            clock=lambda: FIXED_TIME,
        )
        pdp_server = PdpServer(os.path.join(proxy_dir, PDP_SOCKET_NAME), pdp)
        pdp_servers.append(pdp_server)
        pdp_thread = threading.Thread(target=pdp_server.serve_forever, daemon=True)
        pdp_thread.start()
        threads.append(pdp_thread)

        tools_file = real_tmp / f"served-{len(launchers)}.json"
        offered = served if served is not None else [ECHO_TOOL, CHANGED_TOOL_SERVED]
        tools_file.write_text(json.dumps(offered), encoding="utf-8")
        launcher = StandinLauncher(tools_file, behaviour)
        launchers.append(launcher)

        git_path = shutil.which("git")
        assert git_path is not None
        config = ProxyConfig(
            config_version=1,
            session_dir=proxy_dir,
            workspace_root=str(workspace),
            user_home=str(real_tmp / "home"),
            harness_home=str(real_tmp / "harness-home"),
            git_dir=str(workspace / ".git"),
            git_common_dir=str(workspace / ".git"),
            root_session=ROOT,
            profile="default",
            manifest_digest="1" * 64,
            pdp_socket_path=os.path.join(proxy_dir, PDP_SOCKET_NAME),
            git_path=git_path,
            mcp_servers=servers if servers is not None else (standin_server(),),
        )
        runtime = build_proxy(
            config,
            environ={"PATH": os.environ["PATH"]},
            launcher=launcher,
            github=FakeGitHubApi(),
            scanner=FakeScanner(),
        )
        runtimes.append(runtime)
        proxy_path = os.path.join(proxy_dir, PROXY_SOCKET_NAME)
        proxy_thread = threading.Thread(
            target=serve_proxy,
            args=(proxy_path, runtime.dispatcher),
            kwargs={"on_ready": proxy_servers.append},
            daemon=True,
        )
        proxy_thread.start()
        threads.append(proxy_thread)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if os.path.exists(proxy_path) and _connects(proxy_path):
                break
            time.sleep(0.02)
        else:
            raise AssertionError("the proxy socket did not come up")
        return Served(proxy_dir, pdp, engine, runtime, config, launcher, children)

    yield make
    for child in children:
        if child.poll() is None:
            child.kill()
            child.wait()
    for server in proxy_servers:
        server.shutdown()
    for pdp_server in pdp_servers:
        pdp_server.shutdown()
        pdp_server.server_close()
    for thread in threads:
        thread.join(timeout=5.0)
    for runtime in runtimes:
        runtime.pool.stop()
    for launcher in launchers:
        for process in launcher.processes:
            if process.poll() is None:
                process.kill()
            process.wait()
