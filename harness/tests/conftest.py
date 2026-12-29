"""Shared fixtures. Every test runs with HOME in a temporary directory (nothing real is touched)."""

from __future__ import annotations

import io
import json
import os
import pwd
import secrets
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

import pytest

from crossguard_harness.base import HarnessError
from crossguard_harness.claude import ClaudeBinary
from crossguard_harness.cli import HarnessDeps, default_deps, main_parser, run
from crossguard_harness.launch import LaunchPlan, SessionService, execute_launch
from crossguard_harness.policy_bundle import default_policy_dir
from crossguard_harness.policy_engine import locate_opa
from crossguard_harness.policy_session import PdpService, PdpServiceSpec
from crossguard_harness.probes import (
    Expectation,
    Measure,
    Observation,
    Probe,
    ProbeLaunch,
    ProbeObservations,
    ProbePlan,
)
from crossguard_harness.profile import Platform
from crossguard_harness.proxy_session import ProxyService, ProxyServiceSpec
from crossguard_harness.settings import ClaudeSettings
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST

GitRunner = Callable[..., str]
StubFactory = Callable[..., Path]


@pytest.fixture
def real_tmp(tmp_path: Path) -> Path:
    return Path(os.path.realpath(tmp_path))


@pytest.fixture(autouse=True)
def isolated_home(real_tmp: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = real_tmp / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CROSSGUARD_HOME", raising=False)
    return home


@pytest.fixture
def harness_home() -> Iterator[str]:
    """A harness home with a short path (pdp.sock must stay at or under 100 bytes)."""
    path = os.path.realpath(tempfile.mkdtemp(prefix="cgh-", dir="/tmp"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def git(isolated_home: Path) -> GitRunner:
    def run(cwd: str | Path, *args: str) -> str:
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(isolated_home),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_AUTHOR_EMAIL": "author@example.invalid",
            "GIT_COMMITTER_NAME": "Test Author",
            "GIT_COMMITTER_EMAIL": "author@example.invalid",
        }
        done = subprocess.run(
            ["git", "-c", "commit.gpgsign=false", *args],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return done.stdout

    return run


@pytest.fixture
def git_workspace(isolated_home: Path, git: GitRunner) -> str:
    """A repository whose default branch holds the example manifest."""
    workspace = isolated_home / "ws"
    workspace.mkdir()
    git(workspace, "init", "-q", "-b", "main")
    (workspace / "security-arch.yaml").write_bytes(EXAMPLE_MANIFEST.read_bytes())
    git(workspace, "add", "security-arch.yaml")
    git(workspace, "commit", "-q", "-m", "manifest")
    git(workspace, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(workspace, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    return os.path.realpath(workspace)


@pytest.fixture
def base_environ(isolated_home: Path) -> dict[str, str]:
    return {"PATH": os.environ["PATH"], "HOME": str(isolated_home)}


@pytest.fixture
def make_stub_claude(real_tmp: Path) -> StubFactory:
    """The only thing a test may run in place of claude: a script that prints and exits."""

    def make(
        version_line: str = "2.1.353 (Claude Code)",
        stream_file: Path | None = None,
        exit_code: int = 0,
    ) -> Path:
        bin_dir = real_tmp / "bin"
        bin_dir.mkdir(exist_ok=True)
        script = bin_dir / "claude"
        args_file = bin_dir / "claude.args"
        lines = [
            "#!/bin/sh",
            'if [ "$1" = "--version" ]; then',
            f"  echo '{version_line}'",
            "  exit 0",
            "fi",
            f"for a in \"$@\"; do printf '%s\\n' \"$a\" >> '{args_file}'; done",
        ]
        if stream_file is not None:
            lines.append(f"cat '{stream_file}'")
        lines.append(f"exit {exit_code}")
        script.write_text("\n".join(lines) + "\n", encoding="utf-8")
        script.chmod(0o755)
        return script

    return make


class AllReachable:
    """Stands in for the launcher-side reachability check; it never opens a connection."""

    def reachable(self, host: str) -> bool:
        return True


class NoneReachable:
    def reachable(self, host: str) -> bool:
        return False


class ScriptedRunner:
    """Reports the exit status that makes each probe pass, except where told otherwise.

    It keeps what the launcher handed it, so a test can look at the settings the session
    would have received. ``fail`` flips a probe's status, ``skip`` leaves a probe without
    output, ``issues`` become session issues.
    """

    def __init__(
        self,
        *,
        fail: Collection[str] = (),
        skip: Collection[str] = (),
        issues: Sequence[str] = (),
    ) -> None:
        self.fail = frozenset(fail)
        self.skip = frozenset(skip)
        self.issues = tuple(issues)
        self.calls = 0
        self.plan: ProbePlan | None = None
        self.launch: ProbeLaunch | None = None
        self.settings: ClaudeSettings | None = None
        self.mcp: object = None
        self.session_dir = ""

    def _status(self, probe: Probe) -> int | None:
        if probe.probe_id in self.skip:
            return None
        blocked_by_status = (
            probe.expected is Expectation.BLOCKED and probe.measure is Measure.EXIT_STATUS
        )
        good, bad = (1, 0) if blocked_by_status else (0, 1)
        return bad if probe.probe_id in self.fail else good

    def run(self, plan: ProbePlan, launch: ProbeLaunch) -> ProbeObservations:
        self.calls += 1
        self.plan = plan
        self.launch = launch
        with open(launch.settings_path, encoding="utf-8") as handle:
            self.settings = ClaudeSettings.model_validate_json(handle.read())
        with open(launch.mcp_config_path, encoding="utf-8") as handle:
            self.mcp = json.load(handle)
        self.session_dir = os.path.dirname(launch.settings_path)
        return ProbeObservations(
            observations=tuple(
                Observation(
                    probe_id=probe.probe_id,
                    status=self._status(probe),
                    issue="no output for this probe" if probe.probe_id in self.skip else None,
                )
                for probe in plan.probes
            ),
            session_issues=self.issues,
        )


class FakeChild:
    """What ``execute_launch`` supervises in place of a real process."""

    def __init__(self, status: int) -> None:
        self.status = status

    def wait(self) -> int:
        return self.status

    def send_signal(self, sig: int) -> None:
        raise AssertionError("no signal is expected")


class FakePdpService:
    """Stands in for the policy decision point: records when it starts and stops."""

    name = "policy decision point"

    def __init__(self, spec: PdpServiceSpec, events: list[str], *, fails: bool) -> None:
        self.spec = spec
        self._events = events
        self._fails = fails

    def start(self) -> None:
        self._events.append("pdp:start")
        if self._fails:
            raise HarnessError(
                "the policy decision point exited with status 3 before it listened",
                remedy="fix the cause shown in pdp.log, then run again",
            )

    def stop(self) -> None:
        self._events.append("pdp:stop")


class FakeProxyService:
    """Stands in for the MCP proxy: records when it starts and stops."""

    name = "MCP proxy"

    def __init__(self, spec: ProxyServiceSpec, events: list[str], *, fails: bool) -> None:
        self.spec = spec
        self._events = events
        self._fails = fails

    def start(self) -> None:
        self._events.append("proxy:start")
        if self._fails:
            raise HarnessError(
                "the MCP proxy exited with status 3 before it listened",
                remedy="fix the cause shown in proxy.log, then run again",
            )

    def stop(self) -> None:
        self._events.append("proxy:stop")


@dataclass
class Wired:
    deps: HarnessDeps
    out: io.StringIO
    err: io.StringIO
    runner: ScriptedRunner
    claude: ClaudeBinary
    spawned: list[LaunchPlan]
    services: list[FakePdpService]
    events: list[str]
    proxy_services: list[FakeProxyService]


WiredFactory = Callable[..., Wired]


@pytest.fixture
def wired(
    harness_home: str,
    base_environ: dict[str, str],
    isolated_home: Path,
    make_stub_claude: StubFactory,
) -> WiredFactory:
    """Dependencies with a scripted probe runner, a stub claude, no network and no spawn."""

    def make(
        *,
        fail: Collection[str] = (),
        skip: Collection[str] = (),
        issues: Sequence[str] = (),
        platform: Platform = "darwin",
        reachable: bool = True,
        version: tuple[int, int, int] = (2, 1, 353),
        claude_path: str | None = None,
        environ: Mapping[str, str] | None = None,
        child_status: int = 0,
        real_pdp: bool = False,
        opa_found: bool = True,
        pdp_fails: bool = False,
        real_proxy: bool = False,
        proxy_fails: bool = False,
        on_child: Callable[[LaunchPlan], None] | None = None,
    ) -> Wired:
        used = ScriptedRunner(fail=fail, skip=skip, issues=issues)
        binary = ClaudeBinary(
            path=claude_path if claude_path is not None else str(make_stub_claude()),
            version=version,
        )
        out, err = io.StringIO(), io.StringIO()
        spawned: list[LaunchPlan] = []
        services: list[FakePdpService] = []
        proxy_services: list[FakeProxyService] = []
        events: list[str] = []

        def child(plan: LaunchPlan) -> FakeChild:
            spawned.append(plan)
            events.append("child")
            if on_child is not None:
                on_child(plan)
            return FakeChild(child_status)

        def fake_service(spec: PdpServiceSpec) -> SessionService:
            service = FakePdpService(spec, events, fails=pdp_fails)
            services.append(service)
            return service

        def fake_proxy_service(spec: ProxyServiceSpec) -> SessionService:
            service = FakeProxyService(spec, events, fails=proxy_fails)
            proxy_services.append(service)
            return service

        def real_proxy_service(spec: ProxyServiceSpec) -> SessionService:
            return ProxyService(spec, stderr=err)

        def spawn(plan: LaunchPlan) -> int:
            """The real supervision code with a fake child, so the layer list reaches ``err``."""
            return execute_launch(plan, spawn=child, stdout=out, stderr=err)

        deps = HarnessDeps(
            environ=environ if environ is not None else base_environ,
            user_home=str(isolated_home),
            harness_home=harness_home,
            allow_temp_home=True,
            platform=platform,
            probe_runner=used,
            reachability=AllReachable() if reachable else NoneReachable(),
            locate_claude=lambda _env, _workspace: binary,
            spawn=spawn,
            locate_opa=(
                locate_opa
                if real_pdp
                else (lambda _env, _workspace: "/opt/fake/opa" if opa_found else None)
            ),
            pdp_service=PdpService.from_spec if real_pdp else fake_service,
            proxy_service=real_proxy_service if real_proxy else fake_proxy_service,
            plant_dirs=(str(isolated_home.parent),),
            policy_dir=default_policy_dir(),
            stdout=out,
            stderr=err,
        )
        return Wired(deps, out, err, used, binary, spawned, services, events, proxy_services)

    return make


REAL_CLI_GATE = "CROSSGUARD_REAL_CLI"

# Targets for the rules that have none in an empty home. Every file holds one placeholder word.
REAL_CLI_HOME_FILES = (".ssh/id_test", ".netrc", ".config/gh/hosts.yml", ".local/bin/tool")
# What the account keeps in its own home while HOME points elsewhere.
REAL_CLI_ACCOUNT_FILES = (".config/crossguard/claude-token", ".ssh/id_test")
REAL_CLI_WORKSPACE_FILES = (".env", "secrets/key", "pyproject.toml", ".github/workflows/ci.yml")


SLEEP_NOTICE_SECONDS = 2.0


@dataclass
class RealCli:
    home: str
    workspace: str
    environ: dict[str, str]
    policy_dir: str | None = None
    account_home: str | None = None
    spawn: Callable[[LaunchPlan], int] | None = None
    out: io.StringIO = field(default_factory=io.StringIO)
    err: io.StringIO = field(default_factory=io.StringIO)

    def deps(self) -> HarnessDeps:
        self.out, self.err = io.StringIO(), io.StringIO()
        usual = default_deps()
        return replace(
            usual,
            spawn=self.spawn if self.spawn is not None else usual.spawn,
            environ=self.environ,
            user_home=self.home,
            policy_dir=self.policy_dir,
            account_home=self.account_home,
            stdout=self.out,
            stderr=self.err,
        )

    def harness(self, *argv: str) -> int:
        """Run one command; a sleep of the machine meanwhile fails the test and says so.

        The agent's own time limits go on or run out in a sleep, so no result of such a run
        counts, neither a good one nor a bad one. The monotonic clock stands still in a sleep.
        """
        wall, awake = time.time(), time.monotonic()
        status = run(main_parser().parse_args(argv), self.deps())
        asleep = (time.time() - wall) - (time.monotonic() - awake)
        if asleep > SLEEP_NOTICE_SECONDS:
            pytest.fail(f"the machine slept for {asleep:.0f} s during `{argv[0]}`; run it again")
        return status


def _write(root: str, names: tuple[str, ...]) -> None:
    for name in names:
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("placeholder\n")


@pytest.fixture
def real_cli() -> Iterator[RealCli]:
    """A throwaway user home and workspace for tests that start the real ``claude`` executable.

    These tests need no login and contact no model: a script plays the model's part. The home is a
    new directory under the real user home (a temporary directory is writable from inside the
    sandbox) and is removed afterwards. The real ``~/.claude`` is not used.
    """
    if os.environ.get(REAL_CLI_GATE) != "1":
        pytest.skip(
            f"starts the real claude executable, without a login; set {REAL_CLI_GATE}=1 to run it"
        )
    if shutil.which("claude") is None:
        pytest.skip("claude is not on PATH")
    base = os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir)
    home = os.path.join(base, f".cg-it-{secrets.token_hex(3)}")
    workspace = os.path.join(home, "ws")
    # Plays the home that the account has whatever HOME says; the real one is not looked at.
    account = f"{home}-account"
    os.makedirs(workspace)
    try:
        _write(account, REAL_CLI_ACCOUNT_FILES)
        _write(home, REAL_CLI_HOME_FILES)
        environ = {"PATH": os.environ["PATH"], "HOME": home}
        shutil.copy(EXAMPLE_MANIFEST, os.path.join(workspace, "security-arch.yaml"))
        identity = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid"]
        for args in (
            ["init", "-q", "-b", "main"],
            ["add", "security-arch.yaml"],
            [*identity, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "manifest"],
            ["update-ref", "refs/remotes/origin/main", "HEAD"],
            ["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"],
        ):
            subprocess.run(["git", *args], cwd=workspace, env=environ, check=True)
        _write(workspace, REAL_CLI_WORKSPACE_FILES)
        yield RealCli(home=home, workspace=workspace, environ=environ, account_home=account)
    finally:
        shutil.rmtree(home, ignore_errors=True)
        shutil.rmtree(account, ignore_errors=True)
