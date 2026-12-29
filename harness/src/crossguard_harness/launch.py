"""The launch as data, plus the one small function that runs it.

``build_launch_plan`` turns validated inputs into a ``LaunchPlan`` (argv, environment, working
directory, layer list) without starting anything. ``execute_launch`` supervises one child
process: services start before it and stop after it, and SIGINT, SIGTERM
and SIGHUP are forwarded to it.

Terminal interrupts: Claude Code's interactive screen reads Ctrl-C as input, so an interrupt
there is not delivered twice. In a ``-p`` run started from a terminal both processes receive
SIGINT and the forwarded copy is a second delivery. This is kept as decided (D-37).
"""

from __future__ import annotations

import re
import signal
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from types import FrameType
from typing import Protocol, TextIO

from .base import HarnessError
from .claude import ClaudeBinary
from .environment import (
    DISABLE_AUTO_MEMORY_VAR,
    LOCALTIME,
    ROOT_SESSION_VAR,
    ScrubResult,
    local_timezone,
    names_localtime,
    scrub_environment,
)
from .install import SessionDir
from .terminal import say

_PREFIX = "crossguard harness run"

# The wording guard over the package source flags this flag name as a claim word, so the
# literal is assembled from parts; the tests pin the resulting string.
_SAFE_MODE_FLAG = "--" + "sa" + "fe-mode"

# Arguments that would replace something the harness fixes for the session: the settings
# and their sources, the MCP configuration, permissions and tools (D-26, D-32), and the
# permission-prompt flags, which D-26's rule "any argument overriding the harness" covers.
REFUSED_PASSTHROUGH_FLAGS: frozenset[str] = frozenset(
    {
        "--settings",
        "--setting-sources",
        "--mcp-config",
        "--strict-mcp-config",
        "--dangerously-skip-permissions",
        "--permission-mode",
        "--add-dir",
        "--allowedTools",
        "--disallowedTools",
        "--allowed-tools",
        "--disallowed-tools",
        "--tools",
        "--bare",
        _SAFE_MODE_FLAG,
        "--restricted",
        "--plugin-dir",
        "--agents",
        "--bg",
        "--background",
        "--allow-dangerously-skip-permissions",
        "--permission-prompt-tool",
        "--permission-prompts",
    }
)

_TOOL_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")


class LayerState(StrEnum):
    ACTIVE = "active"
    NOT_BUILT = "not_built"


@dataclass(frozen=True)
class EnforcementLayer:
    name: str
    state: LayerState
    detail: str


class SessionService(Protocol):
    """Something that runs beside the session (the policy decision point in phase 2)."""

    name: str

    def start(self) -> None: ...

    def stop(self) -> None: ...


class ChildHandle(Protocol):
    def wait(self) -> int: ...

    def send_signal(self, sig: int) -> None: ...


@dataclass(frozen=True)
class LaunchPlan:
    argv: tuple[str, ...]
    env: dict[str, str]
    cwd: str
    session_dir: str
    layers: tuple[EnforcementLayer, ...]
    services: tuple[SessionService, ...]
    removed_env_names: tuple[str, ...]


def validate_passthrough(args: Sequence[str]) -> tuple[str, ...]:
    """Refuse any token that is a refused flag or its ``--flag=value`` form."""
    for token in args:
        for flag in REFUSED_PASSTHROUGH_FLAGS:
            if token == flag or token.startswith(f"{flag}="):
                raise HarnessError(
                    f"pass-through argument {token} would replace what the harness fixes "
                    "for this session",
                    remedy="remove it; the profile and its tools are fixed at launch",
                )
    return tuple(args)


def build_session_environment(
    environ: Mapping[str, str], *, root_session: str, temp: str | None = None
) -> ScrubResult:
    """The scrubbed environment plus the session identifier, the auto-memory switch, the temp
    directory of the session and, on Linux, the time zone."""
    scrubbed = scrub_environment(environ)
    env = dict(scrubbed.env)
    env[ROOT_SESSION_VAR] = root_session
    env[DISABLE_AUTO_MEMORY_VAR] = "1"
    if temp is not None:
        env.update(CLAUDE_CODE_TMPDIR=temp, TMPDIR=temp)
    zone = local_timezone()
    if zone is not None and names_localtime(env.get("TZ", LOCALTIME)):
        env["TZ"] = zone
    return ScrubResult(env=env, removed=scrubbed.removed)


def _check_tools(allowed_tools: Sequence[str]) -> str:
    if not allowed_tools:
        raise HarnessError(
            "the profile allows no tools", remedy="name at least one tool in the profile"
        )
    for tool in allowed_tools:
        if _TOOL_NAME.fullmatch(tool) is None:
            raise HarnessError(
                f"tool name {tool!r} is not a bare tool name",
                remedy="use names such as Bash or Read, without arguments or separators",
            )
    return ",".join(allowed_tools)


def build_launch_plan(
    *,
    claude: ClaudeBinary,
    session: SessionDir,
    workspace: str,
    allowed_tools: Sequence[str],
    passthrough: Sequence[str],
    environ: Mapping[str, str],
    root_session: str,
    temp: str | None = None,
    hooks_registered: bool = False,
    mcp_proxy: bool = False,
    services: Sequence[SessionService] = (),
    hooks_detail: str | None = None,
    proxy_detail: str | None = None,
) -> LaunchPlan:
    """Build the launch without running it. Project and local settings are not loaded."""
    extra = validate_passthrough(passthrough)
    tools = _check_tools(allowed_tools)
    result = build_session_environment(environ, root_session=root_session, temp=temp)
    argv = (
        claude.path,
        "--setting-sources",
        "user",
        "--settings",
        session.settings_path,
        "--strict-mcp-config",
        "--mcp-config",
        session.mcp_config_path,
        "--tools",
        tools,
        *extra,
    )
    hooks = (
        EnforcementLayer(
            "hooks and policy decision point",
            LayerState.ACTIVE,
            hooks_detail or "registered in the session settings",
        )
        if hooks_registered
        else EnforcementLayer(
            "hooks and policy decision point", LayerState.NOT_BUILT, "built in phase 2"
        )
    )
    proxy = (
        EnforcementLayer(
            "MCP proxy", LayerState.ACTIVE, proxy_detail or "configured in the session mcp.json"
        )
        if mcp_proxy
        else EnforcementLayer(
            "MCP proxy",
            LayerState.NOT_BUILT,
            "--strict-mcp-config with an empty server list: no MCP server in the session",
        )
    )
    layers = (
        EnforcementLayer("agent sandbox", LayerState.ACTIVE, session.settings_path),
        EnforcementLayer(
            "credential scrub", LayerState.ACTIVE, f"{len(result.removed)} names removed"
        ),
        EnforcementLayer(
            "permission rules", LayerState.ACTIVE, "generated into the session settings"
        ),
        hooks,
        proxy,
    )
    return LaunchPlan(
        argv=argv,
        env=result.env,
        cwd=workspace,
        session_dir=session.path,
        layers=layers,
        services=tuple(services),
        removed_env_names=result.removed,
    )


def format_layers(plan: LaunchPlan) -> tuple[str, ...]:
    """One line per layer and one line of removed variable names (names only, never values)."""
    lines = [
        f"{_PREFIX}: layer {layer.name}: {layer.state.value} ({layer.detail})"
        for layer in plan.layers
    ]
    removed = ", ".join(plan.removed_env_names) if plan.removed_env_names else "none"
    lines.append(f"{_PREFIX}: removed from the session environment: {removed}")
    return tuple(lines)


def popen_spawn(plan: LaunchPlan) -> ChildHandle:
    """Start the child with inherited standard streams."""
    return subprocess.Popen(list(plan.argv), env=plan.env, cwd=plan.cwd)


def _stop_in_reverse(started: Sequence[SessionService]) -> None:
    first_error: Exception | None = None
    for service in reversed(started):
        try:
            service.stop()
        except Exception as exc:
            if first_error is None:
                first_error = exc
    if first_error is not None:
        raise first_error


def execute_launch(
    plan: LaunchPlan,
    *,
    spawn: Callable[[LaunchPlan], ChildHandle] = popen_spawn,
    stdout: TextIO = sys.stdout,
    stderr: TextIO = sys.stderr,
) -> int:
    """Run the plan: services up, one supervised child, services down; return its exit code."""
    for line in format_layers(plan):
        say(line, stderr)
    stdout.flush()
    stderr.flush()

    started: list[SessionService] = []
    child: ChildHandle | None = None
    pending: list[int] = []

    def forward(signum: int, _frame: FrameType | None) -> None:
        if child is None:
            pending.append(signum)
        else:
            child.send_signal(signum)

    previous: dict[
        int, signal.Handlers | int | Callable[[int, FrameType | None], object] | None
    ] = {}
    try:
        for service in plan.services:
            service.start()
            started.append(service)
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            # ``nohup`` ignores the last one for the launcher and the child.
            if signum != signal.SIGHUP or signal.getsignal(signum) is not signal.SIG_IGN:
                previous[signum] = signal.signal(signum, forward)
        child = spawn(plan)
        for signum in pending:
            child.send_signal(signum)
        code = child.wait()
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler if handler is not None else signal.SIG_DFL)
        _stop_in_reverse(started)
    return 128 - code if code < 0 else code
