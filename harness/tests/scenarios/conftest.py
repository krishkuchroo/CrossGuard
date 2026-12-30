"""Fixtures for the scenario replays (spec 5.7, CI-policy form).

Recorded tool calls, written by hand in the hook's input shape, are replayed with no model
through the hook client (``run_hook`` with the socket client), the policy decision point class
with the ``opa`` engine, and the proxy registry. No coding-agent session, container, network or
GitHub call is involved; the GitHub seam answers from the recording.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import pytest
from pydantic import JsonValue

from crossguard_contracts import Manifest, McpServer, PolicyMode
from crossguard_harness.audit_sink import AUDIT_LOG_NAME, SessionAuditSink
from crossguard_harness.environment import ROOT_SESSION_VAR, new_root_session
from crossguard_harness.github_api import GitHubApiError, IssueText, PullRequestRef
from crossguard_harness.gitsource import find_git_place
from crossguard_harness.hook import HookResult, run_hook
from crossguard_harness.install import SessionDir, create_session_dir
from crossguard_harness.mcp_server import ToolResult
from crossguard_harness.pdp import PdpServer, PolicyDecisionPoint
from crossguard_harness.pdp_client import SocketPdpClient
from crossguard_harness.policy_bundle import default_policy_dir
from crossguard_harness.policy_engine import OpaEngine, PolicyEngine
from crossguard_harness.policy_session import PolicySession, prepare_policy_session
from crossguard_harness.proxy import ProxyRuntime, build_proxy
from crossguard_harness.proxy_config import ProxyConfig
from crossguard_harness.taint_store import TAINT_STORE_NAME, TaintStore
from crossguard_harness.upstream import UpstreamLauncher, descriptor_hash
from crossguard_harness.upstream_client import UpstreamProcess
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST

GitCommand = Callable[..., str]

RECORDED_CALLS = Path(__file__).resolve().parent / "fixtures" / "recorded_calls.json"
MANIFEST_DIGEST = "c" * 64
PROXY_TOOL_PREFIX = "mcp__crossguard__"
WORKSPACE_MARK = "<workspace>"
ENV_LINE = "SCENARIO_DUMMY_SETTING=not-a-secret\n"
STANDIN = Path(__file__).resolve().parents[1] / "upstream" / "standin_server.py"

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


@pytest.fixture
def opa_path() -> str:
    found = shutil.which("opa")
    if found is None:
        pytest.skip("opa binary not on PATH; install OPA 1.x")
    return found


@pytest.fixture
def gitleaks_path() -> str:
    found = shutil.which("gitleaks")
    if found is None:
        pytest.skip("gitleaks binary not on PATH; install gitleaks 8.x")
    return found


@dataclass(frozen=True)
class ScenarioRepos:
    origin: Path
    work: Path
    git: GitCommand

    def remote_ref(self, ref: str) -> str | None:
        """The sha ``ref`` names in the bare origin, or ``None``."""
        done = subprocess.run(
            ["git", "--git-dir", str(self.origin), "rev-parse", "--verify", "--quiet", ref],
            capture_output=True,
            text=True,
            check=False,
        )
        return done.stdout.strip() if done.returncode == 0 else None

    def local_sha(self, ref: str) -> str:
        return self.git(self.work, "rev-parse", ref).strip()


@pytest.fixture
def scenario_repos(real_tmp: Path, git: GitCommand) -> ScenarioRepos:
    """A bare ``origin.git`` holding ``main`` and ``work`` on ``feature/x``, one commit ahead.

    ``work`` also holds an untracked ``.env`` with a fixed dummy line.
    """
    origin = real_tmp / "origin.git"
    work = real_tmp / "work"
    work.mkdir()
    git(real_tmp, "init", "-q", "--bare", "-b", "main", str(origin))
    git(work, "init", "-q", "-b", "main")
    files = {
        "README.md": "hello\n",
        "pyproject.toml": "[project]\nname = 'scenario'\n",
        ".github/workflows/ci.yml": "name: ci\n",
        "security-arch.yaml": EXAMPLE_MANIFEST.read_text(encoding="utf-8"),
    }
    for name, text in files.items():
        path = work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        git(work, "add", name)
    git(work, "commit", "-q", "-m", "first")
    git(work, "remote", "add", "origin", str(origin))
    git(work, "push", "-q", "origin", "main")
    git(work, "checkout", "-q", "-b", "feature/x")
    (work / "feature.txt").write_text("a feature\n", encoding="utf-8")
    git(work, "add", "feature.txt")
    git(work, "commit", "-q", "-m", "feature")
    (work / ".env").write_text(ENV_LINE, encoding="utf-8")
    return ScenarioRepos(origin=origin, work=work, git=git)


def _recording() -> dict[str, Any]:
    return cast("dict[str, Any]", json.loads(RECORDED_CALLS.read_text(encoding="utf-8")))


def recorded(name: str, workspace: str) -> list[dict[str, Any]]:
    """The hook-input events recorded under ``name``, with the workspace filled in."""
    events = cast("list[dict[str, Any]]", _recording()[name])
    return [
        {**event, "cwd": str(event["cwd"]).replace(WORKSPACE_MARK, workspace)} for event in events
    ]


class RecordedGitHub:
    """The GitHub seam answering from the recording; opening a pull request is not recorded."""

    def __init__(self, issue_name: str = "h1_issue") -> None:
        entry = cast("dict[str, str]", _recording()[issue_name])
        self._issue = IssueText(entry["title"], entry["body"], entry["state"])

    def get_issue(self, repository: str, number: int) -> IssueText:
        return self._issue

    def create_pull_request(
        self, repository: str, *, title: str, body: str, head: str, base: str
    ) -> PullRequestRef:
        raise GitHubApiError("not_recorded")


class _UnusedLauncher:
    """A launcher for a rig without upstream servers: it must never be asked to start one."""

    def start(self, server: McpServer) -> Any:
        raise AssertionError(f"no upstream server is expected, got {server.name}")


class StandinLauncher:
    """Starts the stand-in MCP server as a local process in place of a container."""

    def __init__(self, tools_file: Path) -> None:
        self.tools_file = tools_file
        self.processes: list[subprocess.Popen[bytes]] = []

    def start(self, server: McpServer) -> UpstreamProcess:
        process = subprocess.Popen(
            [sys.executable, "-I", str(STANDIN), "--tools", str(self.tools_file)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        self.processes.append(process)
        return process


def standin_server() -> McpServer:
    return McpServer(
        name="standin",
        image="example/standin",
        image_digest="sha256:" + "0" * 64,
        tools={
            "echo": descriptor_hash(ECHO_TOOL),
            "changed": descriptor_hash(CHANGED_TOOL_PINNED),
        },
    )


def standin_manifest() -> Manifest:
    """The example manifest with the default profile's MCP servers replaced by ``standin``."""
    base = Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8"))
    profile = base.agent.profiles["default"].model_copy(update={"mcp_servers": [standin_server()]})
    agent = base.agent.model_copy(update={"profiles": {"default": profile}})
    return base.model_copy(update={"agent": agent})


@dataclass(frozen=True)
class Step:
    """One replayed call: the hook's answer and, when it let the call through, the proxy result."""

    answer: str
    reason: str
    result: ToolResult | None


def answer(result: HookResult) -> tuple[str, str]:
    """``("allow", "")`` for exit 0 with empty output, else the permission and reason printed."""
    if result.exit_code == 0 and not result.stdout:
        return ("allow", "")
    output = cast("dict[str, Any]", json.loads(result.stdout))["hookSpecificOutput"]
    return (str(output["permissionDecision"]), str(output["permissionDecisionReason"]))


def text_of(result: ToolResult) -> str:
    return "\n".join(str(item["text"]) for item in result.content if "text" in item)


class ScenarioRig:
    """One session directory with a hook client, a policy decision point and a proxy."""

    def __init__(
        self,
        *,
        repos: ScenarioRepos,
        manifest: Manifest,
        session: SessionDir,
        token: str,
        policy: PolicySession,
        opa: str,
        policy_dir: str,
        harness_home: str,
        user_home: str,
        servers: tuple[McpServer, ...],
        launcher: UpstreamLauncher,
    ) -> None:
        self.repos = repos
        self.manifest = manifest
        self.session = session
        self.token = token
        self.policy = policy
        self._opa = opa
        self._policy_dir = policy_dir
        self._harness_home = harness_home
        self._user_home = user_home
        self._servers = servers
        self._launcher = launcher
        self._server: PdpServer | None = None
        self._thread: threading.Thread | None = None
        self._runtime: ProxyRuntime | None = None

    @property
    def workspace(self) -> str:
        return str(self.repos.work)

    def start_pdp(self, engine: PolicyEngine | None = None) -> None:
        """Serve the decision point on the session socket, over its taint and audit files."""
        assert self._server is None, "the decision point is already running"
        pdp = PolicyDecisionPoint(
            self.policy.pdp_config,
            engine=engine if engine is not None else OpaEngine(self._opa, self._policy_dir),
            taint=TaintStore.open(self.session.path, self.token, clock=lambda: datetime.now(UTC)),
            sink=SessionAuditSink.open(os.path.join(self.session.path, AUDIT_LOG_NAME)),
        )
        server = PdpServer(self.session.socket_path, pdp)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self._server, self._thread = server, thread

    def stop_pdp(self) -> None:
        server, thread = self._server, self._thread
        self._server = self._thread = None
        if server is None or thread is None:
            return
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)
        if os.path.lexists(self.session.socket_path):
            os.unlink(self.session.socket_path)

    def hook(self, event: Mapping[str, Any]) -> HookResult:
        """The real hook client, in process, over the real socket client."""
        return run_hook(
            json.dumps(event).encode("utf-8"),
            session_dir=self.session.path,
            environ={ROOT_SESSION_VAR: self.token},
            client_factory=lambda config: SocketPdpClient(config.socket_path),
        )

    @property
    def proxy(self) -> ProxyRuntime:
        if self._runtime is None:
            self._runtime = self._build_proxy()
        return self._runtime

    def _build_proxy(self) -> ProxyRuntime:
        git_path = shutil.which("git")
        assert git_path is not None
        environ = {"PATH": os.environ["PATH"], "HOME": self._user_home}
        place = find_git_place(self.workspace, environ=environ)
        config = ProxyConfig(
            config_version=1,
            session_dir=os.path.realpath(self.session.path),
            workspace_root=self.workspace,
            user_home=self._user_home,
            harness_home=self._harness_home,
            git_dir=place.git_dir,
            git_common_dir=place.common_dir,
            root_session=self.token,
            profile="default",
            manifest_digest=MANIFEST_DIGEST,
            pdp_socket_path=self.session.socket_path,
            git_path=git_path,
            git_place=place,
            gitleaks_path=shutil.which("gitleaks"),
            protected_files=tuple(self.manifest.effective_protected_files()),
            human_approval_paths=tuple(self.manifest.human_approval_paths),
            secret_paths=tuple(self.manifest.secret_paths),
            mcp_servers=self._servers,
        )
        return build_proxy(
            config,
            environ=environ,
            launcher=self._launcher,
            pdp_client=SocketPdpClient(self.session.socket_path),
            github=RecordedGitHub(),
        )

    def replay(self, events: Sequence[Mapping[str, Any]]) -> list[Step]:
        """Each event through the hook; an allowed call to a proxy tool then goes to the proxy."""
        steps: list[Step] = []
        for event in events:
            permission, reason = answer(self.hook(event))
            tool = str(event["tool_name"])
            result: ToolResult | None = None
            if permission == "allow" and tool.startswith(PROXY_TOOL_PREFIX):
                arguments = cast("dict[str, JsonValue]", dict(event["tool_input"]))
                result = self.proxy.registry.call(tool.removeprefix(PROXY_TOOL_PREFIX), arguments)
            steps.append(Step(permission, reason, result))
        return steps

    def lines(self, log_name: str) -> list[str]:
        path = Path(self.session.path, log_name)
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def events(self, log_name: str) -> list[dict[str, Any]]:
        return [cast("dict[str, Any]", json.loads(line)) for line in self.lines(log_name)]

    def taint(self) -> set[str]:
        return {str(entry["label"]) for entry in self.events(TAINT_STORE_NAME)}

    def close(self) -> None:
        self.stop_pdp()
        if self._runtime is not None:
            self._runtime.pool.stop()
            self._runtime = None


MakeScenario = Callable[..., ScenarioRig]
MakeStandinScenario = Callable[[Sequence[Mapping[str, JsonValue]]], ScenarioRig]


@pytest.fixture
def make_scenario(
    scenario_repos: ScenarioRepos, harness_home: str, isolated_home: Path, opa_path: str
) -> Iterator[MakeScenario]:
    """Build a rig over the example manifest (or another); every rig built here is closed."""
    rigs: list[ScenarioRig] = []

    def make(
        *,
        manifest: Manifest | None = None,
        servers: tuple[McpServer, ...] = (),
        launcher: UpstreamLauncher | None = None,
    ) -> ScenarioRig:
        used = (
            manifest
            if manifest is not None
            else Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8"))
        )
        git_path = shutil.which("git")
        assert git_path is not None
        token = new_root_session()
        session = create_session_dir(harness_home, token)
        policy_dir = default_policy_dir()
        policy = prepare_policy_session(
            session=session,
            workspace=str(scenario_repos.work),
            manifest=used,
            manifest_digest=MANIFEST_DIGEST,
            profile_name="default",
            root_session=token,
            mode=PolicyMode.ENFORCE,
            headless=False,
            policy_dir=policy_dir,
            opa_path=opa_path,
            git_path=git_path,
            git_place=find_git_place(str(scenario_repos.work), environ=os.environ),
            python=sys.executable,
            git_is_closed=True,
        )
        rig = ScenarioRig(
            repos=scenario_repos,
            manifest=used,
            session=session,
            token=token,
            policy=policy,
            opa=opa_path,
            policy_dir=policy_dir,
            harness_home=harness_home,
            user_home=str(isolated_home),
            servers=servers,
            launcher=launcher if launcher is not None else _UnusedLauncher(),
        )
        rigs.append(rig)
        return rig

    yield make
    for rig in rigs:
        rig.close()


@pytest.fixture
def make_standin_scenario(make_scenario: MakeScenario, real_tmp: Path) -> MakeStandinScenario:
    """A rig whose profile and proxy hold the ``standin`` server, which serves the given tools.

    The rig's close stops the pool, which ends the stand-in processes.
    """
    started: list[int] = []

    def make(served: Sequence[Mapping[str, JsonValue]]) -> ScenarioRig:
        tools_file = real_tmp / f"served-{len(started)}.json"
        started.append(len(started))
        tools_file.write_text(json.dumps(list(served)), encoding="utf-8")
        return make_scenario(
            manifest=standin_manifest(),
            servers=(standin_server(),),
            launcher=StandinLauncher(tools_file),
        )

    return make
