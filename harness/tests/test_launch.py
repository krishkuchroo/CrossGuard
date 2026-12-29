"""The launch plan, the pass-through refusals and the supervised child (no claude is started)."""

from __future__ import annotations

import io
import os
import signal
from collections.abc import Callable
from types import FrameType

import pytest

from crossguard_harness.base import HarnessError
from crossguard_harness.claude import ClaudeBinary
from crossguard_harness.install import SessionDir
from crossguard_harness.launch import (
    REFUSED_PASSTHROUGH_FLAGS,
    ChildHandle,
    EnforcementLayer,
    LaunchPlan,
    LayerState,
    build_launch_plan,
    build_session_environment,
    execute_launch,
    format_layers,
    validate_passthrough,
)

ROOT_SESSION = "0123456789abcdef0123456789abcdef"
ALLOWED_TOOLS = ("Bash", "Edit", "Read", "Write")
SECRET = "sentinel-secret-5c1e"

D26_FLAGS = (
    "--settings",
    "--setting-sources",
    "--mcp-config",
    "--strict-mcp-config",
    "--dangerously-skip-permissions",
    "--permission-mode",
    "--add-dir",
    "--allowedTools",
    "--disallowedTools",
)
D32_FLAGS = (
    "--allowed-tools",
    "--disallowed-tools",
    "--tools",
    "--bare",
    "--safe-mode",
    "--restricted",
    "--plugin-dir",
    "--agents",
    "--bg",
    "--background",
)
EXTRA_FLAGS = (
    "--allow-dangerously-skip-permissions",
    "--permission-prompt-tool",
    "--permission-prompts",
)


@pytest.fixture
def session() -> SessionDir:
    return SessionDir(
        path="/h/sessions/abc",
        settings_path="/h/sessions/abc/settings.json",
        probe_settings_path="/h/sessions/abc/settings.probe.json",
        mcp_config_path="/h/sessions/abc/mcp.json",
        socket_path="/h/sessions/abc/pdp.sock",
    )


@pytest.fixture
def claude() -> ClaudeBinary:
    return ClaudeBinary(path="/opt/bin/claude", version=(2, 1, 353))


BuildPlan = Callable[..., LaunchPlan]


@pytest.fixture
def build(session: SessionDir, claude: ClaudeBinary) -> BuildPlan:
    def make(**overrides: object) -> LaunchPlan:
        args: dict[str, object] = {
            "claude": claude,
            "session": session,
            "workspace": "/work/space",
            "allowed_tools": ALLOWED_TOOLS,
            "passthrough": (),
            "environ": {"PATH": "/usr/bin", "HOME": "/home/u"},
            "root_session": ROOT_SESSION,
        }
        args.update(overrides)
        return build_launch_plan(**args)  # type: ignore[arg-type]

    return make


def test_the_refused_set_is_exactly_the_decided_flags() -> None:
    assert frozenset((*D26_FLAGS, *D32_FLAGS, *EXTRA_FLAGS)) == REFUSED_PASSTHROUGH_FLAGS
    assert "--safe-mode" in REFUSED_PASSTHROUGH_FLAGS


def test_argv_is_the_fixed_prefix_then_the_passthrough(build: BuildPlan) -> None:
    plan = build(passthrough=("-p", "explain this", "--model", "opus", "--continue"))
    assert plan.argv == (
        "/opt/bin/claude",
        "--setting-sources",
        "user",
        "--settings",
        "/h/sessions/abc/settings.json",
        "--strict-mcp-config",
        "--mcp-config",
        "/h/sessions/abc/mcp.json",
        "--tools",
        "Bash,Edit,Read,Write",
        "-p",
        "explain this",
        "--model",
        "opus",
        "--continue",
    )
    assert plan.cwd == "/work/space"
    assert plan.session_dir == "/h/sessions/abc"


def test_argv_without_passthrough_ends_at_the_tools(build: BuildPlan) -> None:
    plan = build()
    assert plan.argv[-2:] == ("--tools", "Bash,Edit,Read,Write")


@pytest.mark.parametrize("flag", sorted(REFUSED_PASSTHROUGH_FLAGS))
@pytest.mark.parametrize("spelling", ["bare", "equals"])
def test_every_refused_flag_is_refused_in_both_spellings(
    build: BuildPlan, flag: str, spelling: str
) -> None:
    token = flag if spelling == "bare" else f"{flag}=value"
    for passthrough in ((token,), ("-p", "hello", token), (token, "-p", "hello")):
        with pytest.raises(HarnessError) as caught:
            build(passthrough=passthrough)
        assert token in caught.value.message
        assert caught.value.remedy is not None


def test_a_prompt_that_mentions_a_flag_is_data_not_a_flag(build: BuildPlan) -> None:
    plan = build(passthrough=("-p", "please run it with  --tools  Bash", "--settingsfoo"))
    assert plan.argv[-2:] == ("please run it with  --tools  Bash", "--settingsfoo")


def test_validate_passthrough_returns_the_tokens_as_a_tuple() -> None:
    assert validate_passthrough(["-p", "x"]) == ("-p", "x")
    assert validate_passthrough([]) == ()


@pytest.mark.parametrize("tool", ["", "Bash,Edit", "Bash Edit", "mcp__x__y(", "1Bash", "a/b"])
def test_allowed_tools_must_be_bare_names(build: BuildPlan, tool: str) -> None:
    with pytest.raises(HarnessError):
        build(allowed_tools=(tool,))


def test_an_empty_tool_list_is_refused(build: BuildPlan) -> None:
    with pytest.raises(HarnessError):
        build(allowed_tools=())


def test_session_environment_adds_the_two_variables_and_overrides_an_inherited_session() -> None:
    result = build_session_environment(
        {"PATH": "/usr/bin", ROOT_SESSION_VAR_NAME: "old", "GITHUB_TOKEN": SECRET},
        root_session=ROOT_SESSION,
    )
    assert result.env[ROOT_SESSION_VAR_NAME] == ROOT_SESSION
    assert result.env["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] == "1"
    assert result.env["GIT_TERMINAL_PROMPT"] == "0"
    assert "GITHUB_TOKEN" not in result.env
    assert result.removed == ("GITHUB_TOKEN",)


ROOT_SESSION_VAR_NAME = "CROSSGUARD_ROOT_SESSION"


def test_the_plan_environment_is_scrubbed_and_only_names_are_reported(build: BuildPlan) -> None:
    environ = {
        "PATH": "/usr/bin",
        "HOME": "/home/u",
        "GH_TOKEN": SECRET,
        "GIT_CONFIG_COUNT": "1",
        "ANTHROPIC_API_KEY": "kept",
    }
    plan = build(environ=environ)
    assert plan.removed_env_names == ("GH_TOKEN", "GIT_CONFIG_COUNT")
    assert "GH_TOKEN" not in plan.env
    assert plan.env["ANTHROPIC_API_KEY"] == "kept"
    assert plan.env[ROOT_SESSION_VAR_NAME] == ROOT_SESSION
    assert SECRET not in repr(plan)
    assert SECRET not in "\n".join(format_layers(plan))


def _layers(plan: LaunchPlan) -> dict[str, EnforcementLayer]:
    return {layer.name: layer for layer in plan.layers}


def test_layers_report_what_is_built_and_what_is_not(build: BuildPlan) -> None:
    layers = _layers(build())
    assert layers["agent sandbox"].state is LayerState.ACTIVE
    assert layers["credential scrub"].state is LayerState.ACTIVE
    assert layers["permission rules"].state is LayerState.ACTIVE
    assert layers["hooks and policy decision point"].state is LayerState.NOT_BUILT
    assert layers["MCP proxy"].state is LayerState.NOT_BUILT
    assert "/h/sessions/abc/settings.json" in layers["agent sandbox"].detail


def test_hooks_and_proxy_become_active_only_when_registered(build: BuildPlan) -> None:
    layers = _layers(build(hooks_registered=True, mcp_proxy=True))
    assert layers["hooks and policy decision point"].state is LayerState.ACTIVE
    assert layers["MCP proxy"].state is LayerState.ACTIVE


def test_format_layers_prints_one_line_per_layer_and_the_removed_names(build: BuildPlan) -> None:
    plan = build(environ={"PATH": "/usr/bin", "GH_TOKEN": SECRET, "GITHUB_PAT": SECRET})
    lines = format_layers(plan)
    assert len(lines) == len(plan.layers) + 1
    assert lines[0].startswith("crossguard harness run: layer agent sandbox: active (")
    assert any("hooks and policy decision point: not_built" in line for line in lines)
    assert lines[-1] == (
        "crossguard harness run: removed from the session environment: GH_TOKEN, GITHUB_PAT"
    )


def test_format_layers_says_none_when_nothing_was_removed(build: BuildPlan) -> None:
    lines = format_layers(build(environ={"PATH": "/usr/bin"}))
    assert lines[-1] == "crossguard harness run: removed from the session environment: none"


# ---- execute_launch, with an injected spawn ------------------------------------------------


class Recorder(io.StringIO):
    """A text stream that logs writes and flushes into a shared event list."""

    def __init__(self, name: str, events: list[str]) -> None:
        super().__init__()
        self._name = name
        self._events = events

    def write(self, s: str, /) -> int:
        self._events.append(f"{self._name}.write")
        return super().write(s)

    def flush(self) -> None:
        self._events.append(f"{self._name}.flush")


class FakeChild:
    def __init__(
        self,
        events: list[str],
        code: int = 0,
        on_wait: Callable[[], None] | None = None,
    ) -> None:
        self._events = events
        self._code = code
        self._on_wait = on_wait
        self.signals: list[int] = []

    def wait(self) -> int:
        self._events.append("wait")
        if self._on_wait is not None:
            self._on_wait()
        return self._code

    def send_signal(self, sig: int) -> None:
        self.signals.append(sig)


class FakeService:
    def __init__(
        self,
        name: str,
        events: list[str],
        fail_start: bool = False,
    ) -> None:
        self.name = name
        self._events = events
        self._fail_start = fail_start

    def start(self) -> None:
        self._events.append(f"start {self.name}")
        if self._fail_start:
            raise RuntimeError("cannot start")

    def stop(self) -> None:
        self._events.append(f"stop {self.name}")


def _run(
    plan: LaunchPlan,
    child: FakeChild,
    events: list[str],
) -> tuple[int, Recorder, Recorder]:
    out, err = Recorder("stdout", events), Recorder("stderr", events)

    def spawn(received: LaunchPlan) -> ChildHandle:
        assert received is plan
        events.append("spawn")
        return child

    code = execute_launch(plan, spawn=spawn, stdout=out, stderr=err)
    return code, out, err


def test_the_child_exit_code_is_returned(build: BuildPlan) -> None:
    events: list[str] = []
    code, _, _ = _run(build(), FakeChild(events, code=7), events)
    assert code == 7


@pytest.mark.parametrize("dead_by", [signal.SIGTERM, signal.SIGINT, signal.SIGKILL])
def test_a_signal_death_maps_to_128_plus_the_signal(build: BuildPlan, dead_by: int) -> None:
    events: list[str] = []
    code, _, _ = _run(build(), FakeChild(events, code=-int(dead_by)), events)
    assert code == 128 + int(dead_by)
    assert dead_by != signal.SIGTERM or code == 143


def test_streams_are_flushed_before_the_child_starts(build: BuildPlan) -> None:
    events: list[str] = []
    plan = build()
    _run(plan, FakeChild(events), events)
    spawn_at = events.index("spawn")
    before = events[:spawn_at]
    assert "stderr.write" in before
    assert "stdout.flush" in before
    assert "stderr.flush" in before
    assert before.index("stderr.write") < before.index("stderr.flush")


def test_the_layer_lines_go_to_stderr_only(build: BuildPlan) -> None:
    events: list[str] = []
    plan = build()
    _, out, err = _run(plan, FakeChild(events), events)
    assert out.getvalue() == ""
    assert err.getvalue().splitlines() == list(format_layers(plan))


def test_services_start_in_order_before_the_child_and_stop_in_reverse_after(
    build: BuildPlan,
) -> None:
    events: list[str] = []
    services = (FakeService("pdp", events), FakeService("proxy", events))
    plan = build(services=services)
    _run(plan, FakeChild(events), events)
    order = [e for e in events if e.startswith(("start", "stop", "spawn", "wait"))]
    assert order == ["start pdp", "start proxy", "spawn", "wait", "stop proxy", "stop pdp"]


def test_services_stop_when_spawn_raises(build: BuildPlan) -> None:
    events: list[str] = []
    plan = build(services=(FakeService("pdp", events), FakeService("proxy", events)))

    def spawn(_: LaunchPlan) -> ChildHandle:
        raise OSError("exec failed")

    with pytest.raises(OSError, match="exec failed"):
        execute_launch(plan, spawn=spawn, stdout=io.StringIO(), stderr=io.StringIO())
    assert events == ["start pdp", "start proxy", "stop proxy", "stop pdp"]


def test_started_services_stop_when_a_later_one_fails_to_start(build: BuildPlan) -> None:
    events: list[str] = []
    plan = build(
        services=(
            FakeService("pdp", events),
            FakeService("proxy", events, fail_start=True),
        )
    )
    spawned: list[str] = []

    def spawn(_: LaunchPlan) -> ChildHandle:
        spawned.append("spawn")
        return FakeChild(events)

    with pytest.raises(RuntimeError, match="cannot start"):
        execute_launch(plan, spawn=spawn, stdout=io.StringIO(), stderr=io.StringIO())
    assert spawned == []
    assert events == ["start pdp", "start proxy", "stop pdp"]


@pytest.mark.parametrize("sent", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_a_signal_to_stop_is_forwarded_to_the_child_while_it_runs(
    build: BuildPlan, sent: signal.Signals
) -> None:
    events: list[str] = []
    child = FakeChild(events, on_wait=lambda: os.kill(os.getpid(), sent))
    code, _, _ = _run(build(), child, events)
    assert code == 0
    assert child.signals == [int(sent)]


def test_previous_handlers_are_restored(build: BuildPlan) -> None:
    def marker(_signum: int, _frame: FrameType | None) -> None:
        return None

    old_int = signal.signal(signal.SIGINT, marker)
    old_term = signal.signal(signal.SIGTERM, marker)
    try:
        events: list[str] = []
        _run(build(), FakeChild(events), events)
        assert signal.getsignal(signal.SIGINT) is marker
        assert signal.getsignal(signal.SIGTERM) is marker
    finally:
        signal.signal(signal.SIGINT, old_int)
        signal.signal(signal.SIGTERM, old_term)


def test_previous_handlers_are_restored_when_spawn_raises(build: BuildPlan) -> None:
    before = (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM))

    def spawn(_: LaunchPlan) -> ChildHandle:
        raise OSError("exec failed")

    with pytest.raises(OSError):
        execute_launch(build(), spawn=spawn, stdout=io.StringIO(), stderr=io.StringIO())
    assert (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)) == before
