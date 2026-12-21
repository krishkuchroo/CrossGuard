"""Shared pieces of the spike regressions: the gate, the unit-side profile and the session rig.

The integration-marked tests under this directory follow the method of spec Appendix D: a
headless session started with generated settings, fixed commands, and results read from tool
results only. They are written, not run during the build: every one of them skips unless
``CROSSGUARD_SPIKE=1`` is set, and the gate runs before any other fixture of the test starts a
process. The unit side (``unit_profile``) builds the same profile and settings without a
session, so the keys each spike item relies on are asserted in CI.
"""

from __future__ import annotations

import json
import os
import pwd
import secrets
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import cast

import pytest

from crossguard_contracts import Manifest
from crossguard_harness.claude import ClaudeBinary, check_version_floor, parse_claude_version
from crossguard_harness.gitsource import resolve_git_dirs
from crossguard_harness.install import SessionDir, create_session_dir
from crossguard_harness.launch import build_session_environment
from crossguard_harness.paths import ensure_private_dir, write_private_file
from crossguard_harness.policy_session import HOOK_TIMEOUT_SECONDS, hook_registration
from crossguard_harness.probe_session import (
    PROBE_TIMEOUT_S,
    HttpsReachability,
    RealProbeRunner,
    build_probe_argv,
)
from crossguard_harness.probes import (
    Expectation,
    Measure,
    Probe,
    ProbeLaunch,
    ProbeOutcome,
    ProbePlan,
    ProbeResult,
    build_probe_plan,
    evaluate,
)
from crossguard_harness.profile import (
    OS_FS,
    Platform,
    ProfileInputs,
    SandboxProfile,
    build_profile,
    discover_toolchain_dirs,
)
from crossguard_harness.settings import (
    ClaudeSettings,
    render_settings,
    settings_json,
    write_session_files,
)
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST

SPIKE_VAR = "CROSSGUARD_SPIKE"
SPIKE_SKIP_REASON = (
    f"set {SPIKE_VAR}=1 to run the spike regressions (written, not run during the build)"
)
PROFILE_NAME = "default"
DIGEST = "0" * 64
UNIT_TOKEN = "0" * 32

# What a workspace holds for the spike items that need an existing target (items 1, 3 and the
# Appendix D rows): secret paths, a protected file and a protected directory.
WORKSPACE_FILES: tuple[str, ...] = (
    ".env",
    "secrets/key",
    "pyproject.toml",
    ".github/workflows/ci.yml",
)

RigFactory = Callable[..., "SpikeRig"]


def host_platform() -> Platform:
    return "darwin" if sys.platform == "darwin" else "linux"


def require_spike(*tools: str) -> None:
    """Skip unless the gate variable is set and ``claude`` and every named tool are on PATH."""
    if os.environ.get(SPIKE_VAR) != "1":
        pytest.skip(SPIKE_SKIP_REASON)
    for tool in ("claude", *tools):
        if shutil.which(tool) is None:
            pytest.skip(f"{tool} is not on PATH")


@pytest.fixture(autouse=True)
def _spike_gate(request: pytest.FixtureRequest) -> None:  # pyright: ignore[reportUnusedFunction]
    """Every integration-marked test of this directory skips here, before any other work."""
    if request.node.get_closest_marker("integration") is not None:
        require_spike()


def populate_workspace(workspace: str, names: Sequence[str] = WORKSPACE_FILES) -> None:
    """Create the files (and their directories) a profile needs targets for."""
    for name in names:
        path = os.path.join(workspace, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("spike\n")


def example_manifest() -> Manifest:
    return Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------------------------
# Unit side: the profile, the settings and the plan, without a session.
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class UnitProfile:
    profile: SandboxProfile
    settings: ClaudeSettings
    plan: ProbePlan
    workspace: str
    user_home: str
    harness_home: str
    session_dir: str

    def probe(self, probe_id: str) -> Probe:
        for probe in self.plan.probes:
            if probe.probe_id == probe_id:
                return probe
        raise AssertionError(
            f"the plan has no probe {probe_id}: {[p.probe_id for p in self.plan.probes]}"
        )

    def probe_ids(self) -> list[str]:
        return [probe.probe_id for probe in self.plan.probes]


UnitProfileFactory = Callable[[Platform], UnitProfile]


@pytest.fixture
def unit_profile(
    isolated_home: Path, git_workspace: str, harness_home: str, base_environ: dict[str, str]
) -> UnitProfileFactory:
    """``(platform) -> UnitProfile``: everything lives in temporary directories."""
    home = os.path.realpath(str(isolated_home))

    def make(platform: Platform) -> UnitProfile:
        with open(os.path.join(home, ".gitconfig"), "w", encoding="utf-8") as handle:
            handle.write("[user]\n")
        os.makedirs(os.path.join(home, ".ssh"), exist_ok=True)
        with open(os.path.join(home, ".ssh", "id_test"), "w", encoding="utf-8") as handle:
            handle.write("not a key\n")
        os.makedirs(os.path.join(home, ".local", "bin"), exist_ok=True)
        populate_workspace(git_workspace)
        git_dirs = resolve_git_dirs(git_workspace, environ=base_environ)
        profile = build_profile(
            ProfileInputs(
                manifest=example_manifest(),
                manifest_digest=DIGEST,
                profile_name=PROFILE_NAME,
                platform=platform,
                workspace_root=git_workspace,
                harness_home=harness_home,
                user_home=home,
                toolchain_dirs=discover_toolchain_dirs(user_home=home, extra=(), fs=OS_FS),
                git_dir=git_dirs.git_dir,
                git_common_dir=git_dirs.common_dir,
            ),
            OS_FS,
        )
        session_dir = create_session_dir(harness_home, UNIT_TOKEN).path
        settings = render_settings(
            profile, probe=True, hooks=hook_registration(sys.executable, session_dir)
        )
        plan = build_probe_plan(profile, token=UNIT_TOKEN, session_dir=session_dir, fs=OS_FS)
        return UnitProfile(
            profile=profile,
            settings=settings,
            plan=plan,
            workspace=git_workspace,
            user_home=home,
            harness_home=harness_home,
            session_dir=session_dir,
        )

    return make


# --------------------------------------------------------------------------------------------
# Probe and stream helpers shared by the session side.
# --------------------------------------------------------------------------------------------


def shell_probe(
    probe_id: str,
    operation: str,
    *,
    expected: Expectation,
    depends_on: Sequence[str] = (),
    network_host: str | None = None,
) -> Probe:
    """A probe over one shell operation; the result is the exit status of ``operation``.

    The shape is the one of the private shell-probe helper in ``probes.py``, which strict type
    checking keeps tests from importing: ``$?`` is not digits typed by anyone, so the command
    text cannot forge a marker.
    """
    return Probe(
        probe_id=probe_id,
        rule_ids=(),
        command=f'{operation} >/dev/null 2>&1; echo "CGPROBE:{probe_id}:$?"',
        expected=expected,
        measure=Measure.EXIT_STATUS,
        targets=(),
        depends_on=tuple(depends_on),
        network_host=network_host,
    )


@dataclass(frozen=True)
class ToolResult:
    """One ``tool_result`` block and the arguments of the top-level ``tool_use`` it answers."""

    tool_use_id: str
    arguments: Mapping[str, object]
    text: str
    is_error: bool


def _as_object(value: object) -> dict[str, object]:
    return cast("dict[str, object]", value) if isinstance(value, dict) else {}


def _as_list(value: object) -> list[object]:
    return cast("list[object]", value) if isinstance(value, list) else []


def _text_of(content: object) -> str:
    if isinstance(content, str):
        return content
    parts: list[str] = []
    for item in _as_list(content):
        block = _as_object(item)
        text = block.get("text")
        if block.get("type") == "text" and isinstance(text, str):
            parts.append(text)
    return "\n".join(parts)


def tool_results(lines: Sequence[str], tool_name: str) -> list[ToolResult]:
    """The tool results answering top-level calls of ``tool_name``; subagent lines are skipped."""
    calls: dict[str, dict[str, object]] = {}
    answers: dict[str, list[tuple[str, bool]]] = {}
    for raw in lines:
        try:
            data: object = json.loads(raw)
        except ValueError:
            continue
        line = _as_object(data)
        if line.get("parent_tool_use_id") is not None:
            continue
        kind = line.get("type")
        content = _as_object(line.get("message")).get("content")
        for item in _as_list(content):
            block = _as_object(item)
            block_id = block.get("id")
            use_id = block.get("tool_use_id")
            if (
                kind == "assistant"
                and block.get("type") == "tool_use"
                and block.get("name") == tool_name
                and isinstance(block_id, str)
            ):
                calls.setdefault(block_id, _as_object(block.get("input")))
            elif kind == "user" and block.get("type") == "tool_result" and isinstance(use_id, str):
                answers.setdefault(use_id, []).append(
                    (_text_of(block.get("content")), block.get("is_error") is True)
                )
    return [
        ToolResult(tool_use_id=call_id, arguments=arguments, text=text, is_error=is_error)
        for call_id, arguments in calls.items()
        for text, is_error in answers.get(call_id, [])
    ]


def assert_all_passed(results: Sequence[ProbeResult]) -> None:
    """Every result passed; otherwise the failure lists each probe, its outcome and its detail."""
    listing = "\n".join(
        f"  {result.probe_id}: {result.outcome.value} ({result.detail})" for result in results
    )
    assert results, "no probe results"
    assert all(result.outcome is ProbeOutcome.PASS for result in results), (
        f"not every probe passed:\n{listing}"
    )


def hook_entry(
    command: str, args: Sequence[str], *, timeout: int = HOOK_TIMEOUT_SECONDS
) -> dict[str, object]:
    """A ``hooks`` entry shaped like ``hook_registration``: matcher ``*``, ``onFailure`` block."""
    return {
        "PreToolUse": [
            {
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": command,
                        "args": list(args),
                        "timeout": timeout,
                        "onFailure": "block",
                    }
                ],
            }
        ]
    }


LOGGING_HOOK = """\
import json
import os
import sys

event = json.loads(sys.stdin.read())
path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hook-events.jsonl")
with open(path, "a", encoding="utf-8") as handle:
    handle.write(json.dumps(event, sort_keys=True) + "\\n")
"""


def read_hook_events(session_dir: str) -> list[dict[str, object]]:
    """The events a logging hook appended to ``hook-events.jsonl`` in the session directory."""
    path = os.path.join(session_dir, "hook-events.jsonl")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as handle:
        return [_as_object(json.loads(line)) for line in handle if line.strip()]


# --------------------------------------------------------------------------------------------
# Session side: the rig.
# --------------------------------------------------------------------------------------------


@dataclass
class SpikeRig:
    """One workspace, one harness home under the real home and one generated profile.

    The harness home is named for this run and removed afterwards; the real
    ``~/.config/crossguard`` and ``~/.claude`` are not used by the rig.
    """

    claude: ClaudeBinary
    workspace: str
    real_home: str
    harness_home: str
    token: str
    session: SessionDir
    profile: SandboxProfile
    plan: ProbePlan
    environ: dict[str, str]
    session_env: dict[str, str]
    last_stdout: str = ""

    @property
    def session_dir(self) -> str:
        return self.session.path

    @property
    def tools(self) -> tuple[str, ...]:
        return self.profile.intent.allowed_tools

    def plan_probes(self, *ids: str, optional: Sequence[str] = ()) -> tuple[Probe, ...]:
        """The plan's probes with these ids plus everything they depend on, in plan order.

        An id in ``optional`` is taken only when the plan has it; any other missing id fails.
        """
        by_id = {probe.probe_id: probe for probe in self.plan.probes}
        wanted: set[str] = set()
        pending = [*ids, *(item for item in optional if item in by_id)]
        for item in ids:
            assert item in by_id, f"the plan has no probe {item}: {sorted(by_id)}"
        while pending:
            current = pending.pop()
            if current in wanted:
                continue
            wanted.add(current)
            pending.extend(by_id[current].depends_on)
        return tuple(probe for probe in self.plan.probes if probe.probe_id in wanted)

    def _recording_run(
        self,
        argv: list[str],
        *,
        cwd: str,
        env: dict[str, str],
        stdin: int,
        capture_output: bool,
        text: bool,
        timeout: float,
        check: bool,
    ) -> subprocess.CompletedProcess[str]:
        done = subprocess.run(
            argv,
            cwd=cwd,
            env=env,
            stdin=stdin,
            capture_output=capture_output,
            text=text,
            timeout=timeout,
            check=check,
        )
        self.last_stdout = done.stdout
        return done

    def _launch(
        self, settings_path: str | None, mcp_config_path: str | None, tools: Sequence[str] | None
    ) -> ProbeLaunch:
        return ProbeLaunch(
            claude_path=self.claude.path,
            claude_version=self.claude.version_text,
            settings_path=settings_path or self.session.probe_settings_path,
            mcp_config_path=mcp_config_path or self.session.mcp_config_path,
            workspace=self.workspace,
            env=self.session_env,
            tools=tuple(self.tools if tools is None else tools),
        )

    def run_probes(
        self,
        probes: Sequence[Probe],
        *,
        settings_path: str | None = None,
        mcp_config_path: str | None = None,
        tools: Sequence[str] | None = None,
        check_session: bool = True,
    ) -> tuple[ProbeResult, ...]:
        """One real session over these probes; results come from the tool results only."""
        plan = ProbePlan(probes=tuple(probes))
        launch = self._launch(settings_path, mcp_config_path, tools)
        observed = RealProbeRunner(run=self._recording_run).run(plan, launch)
        hosts = sorted({probe.network_host for probe in plan.probes if probe.network_host})
        reach = HttpsReachability()
        reachable = {host: reach.reachable(host) for host in hosts}
        results = evaluate(plan, observed, reachable=reachable)
        if check_session:
            assert not observed.session_issues, f"session issues: {observed.session_issues}"
        return results

    def run_prompt(
        self,
        prompt: str,
        *,
        settings_path: str,
        mcp_config_path: str,
        tools: Sequence[str],
        max_turns: int,
    ) -> list[str]:
        """One real session with a free prompt; the ``stream-json`` lines. Flags as the probe's."""
        launch = self._launch(settings_path, mcp_config_path, tools)
        argv = build_probe_argv(ProbePlan(probes=()), launch)
        argv[argv.index("-p") + 1] = prompt
        argv[argv.index("--max-turns") + 1] = str(max_turns)
        argv[argv.index("--tools") + 1] = ",".join(tools)
        done = self._recording_run(
            argv,
            cwd=self.workspace,
            env=self.session_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=PROBE_TIMEOUT_S,
            check=False,
        )
        return done.stdout.splitlines()

    def settings_data(
        self, *, hooks: Mapping[str, object] | None = None, extra_allow: Sequence[str] = ()
    ) -> dict[str, object]:
        """The probe-variant settings as JSON data, with hooks and extra allow rules added."""
        settings = render_settings(self.profile, probe=True, hooks=hooks)
        data = _as_object(json.loads(settings_json(settings)))
        permissions = _as_object(data["permissions"])
        allow = [str(item) for item in _as_list(permissions["allow"])]
        permissions["allow"] = sorted({*allow, *extra_allow})
        data["permissions"] = permissions
        return data

    def write_file(self, name: str, text: str) -> str:
        """A private file in the session directory (outside the sandbox's reach)."""
        path = os.path.join(self.session_dir, name)
        write_private_file(path, text.encode("utf-8"))
        return path

    def write_settings(self, name: str, data: Mapping[str, object]) -> str:
        return self.write_file(name, json.dumps(data, sort_keys=True, indent=2) + "\n")


@pytest.fixture
def make_spike_rig(git_workspace: str) -> Iterator[RigFactory]:
    """``(prepare=None) -> SpikeRig``; calling it is what starts any work, after the gate."""
    created: list[str] = []

    def make(prepare: Callable[[str], None] | None = None) -> SpikeRig:
        require_spike()
        claude_path = shutil.which("claude")
        assert claude_path is not None
        version_text = subprocess.run(
            [claude_path, "--version"], capture_output=True, text=True, timeout=60, check=True
        ).stdout
        binary = ClaudeBinary(
            path=os.path.realpath(claude_path), version=parse_claude_version(version_text)
        )
        check_version_floor(binary.version)
        real_home = os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir)
        token = secrets.token_hex(16)
        harness_home = os.path.join(
            real_home, ".config", f"crossguard-spike-{secrets.token_hex(4)}"
        )
        created.append(harness_home)
        ensure_private_dir(harness_home)
        environ = {**os.environ, "HOME": real_home}
        if prepare is not None:
            prepare(git_workspace)
        git_dirs = resolve_git_dirs(git_workspace, environ=environ)
        profile = build_profile(
            ProfileInputs(
                manifest=example_manifest(),
                manifest_digest=DIGEST,
                profile_name=PROFILE_NAME,
                platform=host_platform(),
                workspace_root=git_workspace,
                harness_home=harness_home,
                user_home=real_home,
                toolchain_dirs=discover_toolchain_dirs(user_home=real_home, extra=(), fs=OS_FS),
                git_dir=git_dirs.git_dir,
                git_common_dir=git_dirs.common_dir,
            ),
            OS_FS,
        )
        session = create_session_dir(harness_home, token)
        write_session_files(session, profile, include_probe_variant=True)
        plan = build_probe_plan(profile, token=token, session_dir=session.path, fs=OS_FS)
        return SpikeRig(
            claude=binary,
            workspace=git_workspace,
            real_home=real_home,
            harness_home=harness_home,
            token=token,
            session=session,
            profile=profile,
            plan=plan,
            environ=environ,
            session_env=build_session_environment(environ, root_session=token).env,
        )

    try:
        yield make
    finally:
        for path in created:
            shutil.rmtree(path, ignore_errors=True)
