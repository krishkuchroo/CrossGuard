"""The MCP proxy: the git tools and the upstream tools behind one tool registry (D-08, D-17).

``ProxyToolRegistry`` is what the dispatcher serves. A call to a git tool goes to ``GitTools``,
which asks the policy decision point itself. A call to an upstream tool follows one order:
the pool checks the tool is pinned, the arguments fit its schema and the breaker is closed
(``prepare``); the policy decision point is asked with the ``mcp_call`` label, which taints the
session before any upstream contact; and only an effective allow reaches ``forward``. Every
text the session sees is written by this code: a refusal line, or the upstream's own result
content on success.

``build_proxy`` assembles the registry from a ``ProxyConfig``. The GitHub token is read there,
once, and held in memory by the objects that need it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from types import FrameType
from typing import Protocol

from pydantic import JsonValue

from crossguard_contracts import ArgLabel, NormalisedArgs

from .base import HarnessError
from .decision_store import SessionDecisionStore
from .git_ops import GitleaksScanner, GitRunner, SecretScanner
from .git_tools import (
    GIT_TOOL_DESCRIPTORS,
    GIT_TOOL_NAMES,
    GitTools,
    GitToolsSettings,
    ToolOutcome,
)
from .github_api import GitHubApi, UrllibGitHubApi, load_github_token
from .mcp_server import McpDispatcher, ToolResult
from .paths import write_private_file
from .pdp_client import PdpClient, SocketPdpClient
from .proxy_calls import ANSWERED, NOT_SENT, TOOL_ERROR, UNKNOWN, CallLog, refused_by_proxy
from .proxy_config import ProxyConfig, read_proxy_config
from .proxy_policy import Gate, ProxyAudit, ProxyPolicyClient, open_proxy_audit, refusal_text
from .proxy_relay import PROXY_SOCKET_NAME
from .proxy_session import PROXY_STATUS_NAME
from .proxy_socket import serve_proxy
from .upstream import (
    PreparedCall,
    Refusal,
    UpstreamEvent,
    UpstreamLauncher,
    UpstreamPool,
)
from .upstream_launcher import DockerLauncher, credential_store_paths

__all__ = [
    "PROXY_STATUS_NAME",
    "ProxyRuntime",
    "ProxyToolRegistry",
    "build_proxy",
    "event_bridge",
    "main",
    "write_status",
]

_PLAIN_NAME = re.compile(r"^[A-Za-z0-9_-]{1,140}$")

# What would change a refusal the pool decides, by rule id. Fixed texts: nothing an upstream
# server or the session wrote is repeated in them.
_WOULD_CHANGE_IF: dict[str, str] = {
    "proxy.tool_unknown": "the call names a tool the proxy offers",
    "proxy.descriptor_hash_mismatch": (
        "the manifest on the default branch pins the descriptor the server now offers"
    ),
    "proxy.tool_not_in_profile": "the manifest on the default branch lists the tool",
    "proxy.tool_invalid": "the server offers a usable descriptor for the tool",
    "proxy.server_unavailable": "the server starts",
    "proxy.arguments_invalid": "the arguments fit the tool's input schema",
    "proxy.circuit_open": "the server answers again",
    "proxy.upstream_failed": "the server answers the call",
}
_DEFAULT_WOULD_CHANGE_IF = "the call is one the proxy accepts"


def _shown(name: str) -> str:
    """The tool name as written when it is plain; a fixed-length stand-in otherwise."""
    if _PLAIN_NAME.fullmatch(name):
        return name
    return "sha256:" + hashlib.sha256(name.encode("utf-8", errors="surrogatepass")).hexdigest()[:12]


def _items(content: JsonValue) -> tuple[dict[str, JsonValue], ...]:
    if not isinstance(content, list):
        return ()
    return tuple(item for item in content if isinstance(item, dict))


class GitToolCalls(Protocol):
    """What the registry needs of the git tools: ``GitTools`` is the real one."""

    def call(self, name: str, arguments: Mapping[str, JsonValue]) -> ToolOutcome: ...


class UpstreamCalls(Protocol):
    """What the registry needs of the upstream pool: ``UpstreamPool`` is the real one."""

    def tools(self) -> list[dict[str, JsonValue]]: ...

    def prepare(self, exposed_name: str, arguments: JsonValue) -> PreparedCall | Refusal: ...

    def forward(self, call: PreparedCall) -> dict[str, JsonValue] | Refusal: ...


class ProxyToolRegistry:
    """The tool list and the call path of the proxy."""

    def __init__(
        self,
        git_tools: GitToolCalls,
        pool: UpstreamCalls,
        *,
        policy: ProxyPolicyClient,
        audit: ProxyAudit,
    ) -> None:
        self._git_tools = git_tools
        self._pool = pool
        self._policy = policy
        self._audit = audit
        self._tools: tuple[Mapping[str, JsonValue], ...] = (
            *GIT_TOOL_DESCRIPTORS,
            *pool.tools(),
        )

    def tools(self) -> Sequence[Mapping[str, JsonValue]]:
        return self._tools

    def call(
        self, name: str, arguments: dict[str, JsonValue], *, call_id: str | None = None
    ) -> ToolResult:
        if name in GIT_TOOL_NAMES:
            outcome = self._git_tools.call(name, arguments)
            return ToolResult.text(outcome.text, is_error=outcome.is_error, fact=outcome.fact)
        prepared = self._pool.prepare(name, arguments)
        if isinstance(prepared, Refusal):
            return self._refused(name, prepared)
        gate = self._policy.ask(
            name,
            NormalisedArgs(mcp_server=prepared.tool.server, mcp_tool=prepared.tool.tool),
            labels=[ArgLabel.MCP_CALL],
            raw_arguments=arguments,
            call_id=call_id,
        )
        if not gate.allowed:
            return ToolResult.text(gate.text, is_error=True, fact=gate.fact)
        return self._forward(prepared, gate)

    def _refused(self, name: str, refusal: Refusal) -> ToolResult:
        would_change_if = _WOULD_CHANGE_IF.get(refusal.rule_id, _DEFAULT_WOULD_CHANGE_IF)
        event = self._audit.refusal(
            refusal.rule_id,
            tool=_shown(name),
            reason=refusal.text,
            would_change_if=would_change_if,
        )
        return ToolResult.text(
            refusal_text(refusal.rule_id, refusal.text, would_change_if, event.event_id),
            is_error=True,
            fact=refused_by_proxy(refusal.rule_id, event.event_id),
        )

    def _forward(self, prepared: PreparedCall, gate: Gate) -> ToolResult:
        linked = gate.event_id
        server, tool = prepared.tool.server, prepared.tool.tool
        result = self._pool.forward(prepared)
        if isinstance(result, Refusal):
            self._audit.operational(
                "upstream_call_failed",
                {"server": server, "tool": tool, "rule_id": result.rule_id, "text": result.text},
                pdp_event=linked,
            )
            stage = result.stage if result.stage is not None else UNKNOWN
            fact = replace(gate.fact, stage=stage)
            if stage == NOT_SENT:
                fact = replace(fact, rule_id=result.rule_id)
            return ToolResult.text(result.text, is_error=True, fact=fact)
        content = _items(result["content"])
        is_error = result["isError"] is True
        self._audit.operational(
            "upstream_call",
            {"server": server, "tool": tool, "is_error": is_error, "items": len(content)},
            pdp_event=linked,
        )
        return ToolResult(
            content=content,
            is_error=is_error,
            fact=replace(gate.fact, stage=TOOL_ERROR if is_error else ANSWERED),
        )


def event_bridge(audit: ProxyAudit) -> Callable[[UpstreamEvent], None]:
    """A pool callback that writes each upstream event as an operational audit event."""

    def write(event: UpstreamEvent) -> None:
        body: dict[str, JsonValue] = {"server": event.server}
        if event.tool is not None:
            body["tool"] = event.tool
        if event.detail:
            body["detail"] = event.detail
        audit.operational(event.kind, body)

    return write


@dataclass
class ProxyRuntime:
    """Everything a running proxy holds: ``pool.stop()`` ends the upstream processes."""

    dispatcher: McpDispatcher
    registry: ProxyToolRegistry
    pool: UpstreamPool
    audit: ProxyAudit


def build_proxy(
    config: ProxyConfig,
    *,
    environ: Mapping[str, str],
    launcher: UpstreamLauncher | None = None,
    pdp_client: PdpClient | None = None,
    github: GitHubApi | None = None,
    scanner: SecretScanner | None = None,
) -> ProxyRuntime:
    """Assemble the proxy from its configuration. Raises ``HarnessError`` when git is missing."""
    if config.git_path is None:
        raise HarnessError(
            "git was not found on PATH entries outside the workspace",
            remedy="install git, then run again",
        )
    token = load_github_token(environ, config.gh_path)
    audit = open_proxy_audit(
        config.session_dir,
        root_session=config.root_session,
        workspace_root=config.workspace_root,
        secrets=lambda: (token,) if token else (),
    )
    policy = ProxyPolicyClient(
        pdp_client if pdp_client is not None else SocketPdpClient(config.pdp_socket_path),
        root_session=config.root_session,
        profile=config.profile,
        manifest_digest=config.manifest_digest,
    )
    git_tools = GitTools(
        GitToolsSettings(
            workspace=config.workspace_root,
            protected_files=config.protected_files,
            human_approval_paths=config.human_approval_paths,
            secret_paths=config.secret_paths,
        ),
        policy=policy,
        audit=audit,
        runner=GitRunner(
            config.git_path, config.workspace_root, place=config.git_place, environ=environ
        ),
        scanner=(
            scanner
            if scanner is not None
            else GitleaksScanner(config.gitleaks_path, cwd=config.session_dir)
        ),
        github=github if github is not None else UrllibGitHubApi(token),
        lookup_decision=SessionDecisionStore(config.session_dir).get,
    )
    used_launcher: UpstreamLauncher = (
        launcher
        if launcher is not None
        else DockerLauncher(
            config.docker_path,
            forbidden_roots=(
                config.harness_home,
                config.git_dir,
                config.git_common_dir,
                *credential_store_paths(config.user_home),
            ),
            environ=environ,
        )
    )
    pool = UpstreamPool.start(
        config.mcp_servers,
        used_launcher,
        on_event=event_bridge(audit),
        call_timeout=config.call_timeout_seconds,
    )
    try:
        registry = ProxyToolRegistry(git_tools, pool, policy=policy, audit=audit)
        dispatcher = McpDispatcher(registry, calls=CallLog(config.session_dir))
    except BaseException:
        pool.stop()
        raise
    return ProxyRuntime(dispatcher=dispatcher, registry=registry, pool=pool, audit=audit)


def _status_lines(runtime: ProxyRuntime) -> dict[str, object]:
    unavailable: list[dict[str, str]] = []
    refused: list[dict[str, str]] = []
    unlisted: dict[str, int] = {}
    started: list[str] = []
    for event in runtime.pool.events:
        if event.kind == "upstream_started":
            started.append(event.server)
        elif event.kind == "upstream_unavailable":
            unavailable.append({"server": event.server, "reason": event.detail})
        elif event.kind == "descriptor_mismatch" and event.tool is not None:
            refused.append(
                {"server": event.server, "tool": event.tool, "reason": "descriptor hash mismatch"}
            )
        elif event.kind == "tool_rejected" and event.tool is not None:
            refused.append({"server": event.server, "tool": event.tool, "reason": event.detail})
        elif event.kind == "tool_not_offered" and event.tool is not None:
            refused.append(
                {"server": event.server, "tool": event.tool, "reason": "not offered by the server"}
            )
        elif event.kind == "tool_not_in_profile":
            unlisted[event.server] = unlisted.get(event.server, 0) + 1
    return {
        "git_tools": list(GIT_TOOL_NAMES),
        "upstream_tools": [str(tool["name"]) for tool in runtime.pool.tools()],
        "started": started,
        "unavailable": unavailable,
        "refused": refused,
        "unlisted_tools": unlisted,
    }


def write_status(session_dir: str, runtime: ProxyRuntime) -> str:
    """Write ``proxy-status.json`` (mode 0600): manifest names and fixed reasons only."""
    path = os.path.join(session_dir, PROXY_STATUS_NAME)
    text = json.dumps(_status_lines(runtime), sort_keys=True, indent=2) + "\n"
    write_private_file(path, text.encode("utf-8"))
    return path


class _StopRequested(BaseException):
    """Raised by the signal handler to leave ``serve_forever``."""


def _raise_stop(signum: int, frame: FrameType | None) -> None:
    raise _StopRequested


def _run(session_dir: str) -> None:
    if not os.path.isabs(session_dir):
        raise HarnessError(
            f"--session-dir {session_dir!r} is not an absolute path",
            remedy="start the MCP proxy through the launcher",
        )
    config = read_proxy_config(session_dir)
    signal.signal(signal.SIGTERM, _raise_stop)
    signal.signal(signal.SIGINT, _raise_stop)
    runtime = build_proxy(config, environ=os.environ)
    try:
        write_status(config.session_dir, runtime)
        serve_proxy(os.path.join(config.session_dir, PROXY_SOCKET_NAME), runtime.dispatcher)
    finally:
        runtime.pool.stop()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="crossguard_harness.proxy")
    parser.add_argument("--session-dir", required=True)
    args = parser.parse_args(argv)
    try:
        _run(str(args.session_dir))
    except _StopRequested:
        return 0
    except HarnessError as error:
        print(f"crossguard proxy: {error.message}", file=sys.stderr)
        if error.remedy:
            print(f"crossguard proxy: {error.remedy}", file=sys.stderr)
        return 2
    except OSError as error:
        print(f"crossguard proxy: {error.strerror or type(error).__name__}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
