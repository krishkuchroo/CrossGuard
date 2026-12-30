"""``crossguard harness``: the subcommands of the launcher.

The dispatcher in ``cli/`` owns the process; this module owns the subcommands and also
ships a console script, ``crossguard-harness``, so they can be used before it registers them.

``init`` generates the sandbox profile from the manifest on the default branch, probes it in a
throwaway session and writes an install record only when every probe passed. ``run`` regenerates
the profile, refuses when it no longer matches the record, and starts the coding agent.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import sys
import tempfile
from collections.abc import Callable, Generator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol, TextIO

from pydantic import ValidationError

from crossguard_contracts import PolicyMode

from . import decisions, why
from .base import HarnessError
from .claude import ClaudeBinary, check_version_floor, locate_claude
from .environment import new_root_session, timezone_is_lost
from .gitsource import LoadedManifest, find_git_place, load_manifest, resolve_git_dirs
from .install import (
    InstallRecord,
    SessionDir,
    create_session_dir,
    install_refusals,
    read_install_record,
    workspace_id,
    write_install_record,
)
from .launch import (
    LaunchPlan,
    SessionService,
    build_launch_plan,
    build_session_environment,
    execute_launch,
    validate_passthrough,
)
from .linux_sandbox import sandbox_advice
from .own_git import GitPlace
from .paths import (
    account_home,
    check_workspace_root,
    ensure_private_dir,
    find_executable,
    refuse_unsafe_home,
    resolve_dir,
    resolve_harness_home,
)
from .policy_bundle import check_policy_dir, default_policy_dir
from .policy_engine import locate_opa
from .policy_session import (
    PdpService,
    PdpServiceSpec,
    check_harness_outside_workspace,
    is_headless,
    prepare_policy_session,
    resumes_conversation,
)
from .probe_session import PLANT_DIRS, HttpsReachability, ScriptedProbeRunner, planted_file
from .probe_stream import collect_stream
from .probes import (
    READ_DENY_OUTSIDE_PROBE,
    HostReachability,
    ProbeLaunch,
    ProbeOutcome,
    ProbePlan,
    ProbeResult,
    ProbeRunner,
    all_passed,
    build_probe_plan,
    evaluate,
)
from .profile import (
    MAX_ADVISED_PATH,
    OS_FS,
    FsView,
    Platform,
    ProfileInputs,
    SandboxProfile,
    build_profile,
    discover_toolchain_dirs,
    may_be_advised,
    opened_directories,
    read_only_notice,
    select_profile,
    unmarked_tools_notices,
    writable_directories,
)
from .proxy_session import (
    PROXY_SOCKET_NAME,
    ProxyService,
    ProxyServiceSpec,
    prepare_proxy_session,
    proxy_registration,
)
from .replay import HARNESS_ERROR, call_outcomes, read_calls, replay_arguments, spawn_captured
from .sandbox_exec import COMPLETED as EXEC_COMPLETED
from .sandbox_exec import DEFAULT_TIMEOUT_S, ExecResult, exec_command, run_in_sandbox
from .scripted_model import ScriptedModel
from .session_report import SessionFacts, build_report, check_report_path, write_report
from .session_temp import SessionTemp, orderly_stop, session_temp, session_temp_reads
from .settings import (
    closed_to_commands,
    compute_digests,
    render_settings,
    write_session_files,
)
from .system_reads import (
    closed_path_entries,
    closed_programs,
    discover_system_reads,
)
from .terminal import listing, say
from .upstream import hash_tool_json
from .user_settings import UserSettings, read_user_settings, user_settings_path

EXIT_OK = 0
EXIT_PROBES_FAILED = 1
EXIT_NOT_RUN = 1
EXIT_REFUSED = 2
MCP_HASH_MAX_BYTES = 1_048_576
PROBE_TOOLS = ("Bash",)

USER_SETTINGS_NOTICE = (
    "user-level settings: ~/.claude/settings.json still merges into harness sessions "
    "(--setting-sources user); lists there can widen the sandbox, and only probed rules show it"
)
LOST_TIMEZONE_NOTICE = (
    "time zone: /etc/localtime is no zone of /usr/share/zoneinfo and commands cannot read it, so "
    "they use UTC; set TZ to have another one"
)
CLOSED_PROGRAMS_NOTICE = (
    "closed to commands: {} programs that a directory on PATH only leads to; a session does not "
    "find them"
)
NO_ADVICE_NOTICE = (
    "  no option is given for {}: a command could have changed where the link leads, or it leads "
    "into a home or another place that is not to be opened"
)
NAMED_PROGRAMS = 3
NAMED_ENTRIES = 10
ADVISED_DIRECTORIES = 10
AGENT_WRITES = "/tmp/claude"
"""Where the agent lets every command write, besides what the profile says."""
CLOSED_PATH_NOTICE = (
    "on PATH, but closed to commands: {}; a session does not find the programs there unless "
    "--toolchain-dir names the directory they are installed in"
)
PROJECT_SETTINGS_NOTICE = (
    "project settings are not loaded; project CLAUDE.md and rules may not load either"
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class HarnessDeps:
    """Everything the subcommands reach outside the process through, so tests can inject it."""

    environ: Mapping[str, str]
    user_home: str
    account_home: str | None = None
    """The home of the account itself, which ``HOME`` may differ from."""
    harness_home: str | None = None
    allow_temp_home: bool = False
    platform: Platform | None = None
    fs: FsView = OS_FS
    probe_runner: ProbeRunner | None = None
    locate_claude: Callable[[Mapping[str, str], str], ClaudeBinary] | None = None
    reachability: HostReachability | None = None
    spawn: Callable[[LaunchPlan], int] | None = None
    locate_opa: Callable[[Mapping[str, str], str], str | None] | None = None
    pdp_service: Callable[[PdpServiceSpec], SessionService] | None = None
    proxy_service: Callable[[ProxyServiceSpec], SessionService] | None = None
    run_in_sandbox: Callable[..., ExecResult] = run_in_sandbox
    spawn_captured: Callable[[LaunchPlan, TextIO], int] = spawn_captured
    sandbox_advice: Callable[[Mapping[str, str], str], Sequence[str]] | None = None
    plant_dirs: Sequence[str] = PLANT_DIRS
    policy_dir: str | None = None
    python: str = field(default_factory=lambda: os.path.abspath(sys.executable))
    clock: Callable[[], datetime] = _utc_now
    stdin: TextIO = field(default_factory=lambda: sys.stdin)
    stdout: TextIO = field(default_factory=lambda: sys.stdout)
    stderr: TextIO = field(default_factory=lambda: sys.stderr)


def default_deps() -> HarnessDeps:
    return HarnessDeps(
        environ=dict(os.environ),
        user_home=os.path.realpath(Path.home()),
        account_home=account_home(),
        probe_runner=ScriptedProbeRunner(),
        locate_claude=locate_claude,
        reachability=HttpsReachability(),
        spawn=execute_launch,
        locate_opa=locate_opa,
        pdp_service=PdpService.from_spec,
        proxy_service=ProxyService.from_spec,
        sandbox_advice=sandbox_advice,
    )


class _SubparserFactory(Protocol):
    def add_parser(
        self, name: str, *, allow_abbrev: bool, help: str
    ) -> argparse.ArgumentParser: ...


def add_arguments(parser: argparse.ArgumentParser) -> _SubparserFactory:
    commands = parser.add_subparsers(dest="harness_command", required=True)
    init = commands.add_parser(
        "init",
        allow_abbrev=False,
        help="generate the sandbox profile for a workspace and probe it",
    )
    init.add_argument("--profile", required=True, help="agent profile name from the manifest")
    init.add_argument("--workspace", default=".", help="the repository the session works in")
    init.add_argument("--manifest-ref", default=None, help="git ref to read the manifest from")
    init.add_argument(
        "--toolchain-dir",
        action="append",
        default=[],
        help="a directory the session may read besides the workspace (repeatable)",
    )
    launch = commands.add_parser(
        "run",
        allow_abbrev=False,
        help="start a session with the sandbox profile that init probed",
    )
    launch.add_argument("--profile", required=True, help="agent profile name from the manifest")
    launch.add_argument("--workspace", default=".", help="the repository the session works in")
    launch.add_argument(
        "--audit-only",
        action="store_true",
        help="record every decision and deny nothing",
    )
    launch.add_argument(
        "--unattended",
        action="store_true",
        help="for a -p session with nobody to ask: accept in advance what the agent would ask "
        "about; the hook, the deny rules and the sandbox still apply",
    )
    launch.add_argument(
        "--report", default=None, metavar="FILE", help="write a JSON report of the session here"
    )
    launch.add_argument(
        "claude_args",
        nargs="*",
        metavar="CLAUDE_ARGS",
        help="arguments after -- are passed to claude",
    )
    execute = commands.add_parser(
        "exec",
        allow_abbrev=False,
        help="run one program inside the agent sandbox, without an agent, hook or policy",
    )
    execute.add_argument("--profile", required=True, help="agent profile name from the manifest")
    execute.add_argument("--workspace", default=".", help="the repository the program works in")
    execute.add_argument(
        "--timeout", type=int, default=DEFAULT_TIMEOUT_S, help="seconds before it is ended"
    )
    execute.add_argument("program", nargs="+", metavar="PROGRAM", help="after --: program, args")
    replay = commands.add_parser(
        "replay",
        allow_abbrev=False,
        help="play tool calls through a whole protected session, without a model",
    )
    replay.add_argument("--profile", required=True, help="agent profile name from the manifest")
    replay.add_argument("--workspace", default=".", help="the repository the session works in")
    replay.add_argument("--audit-only", action="store_true", help="record and deny nothing")
    replay.add_argument(
        "--calls",
        default="-",
        metavar="FILE",
        help="one JSON object per line with tool_name and tool_input (default: standard input)",
    )
    decisions.add_arguments(
        commands.add_parser(
            "decisions",
            allow_abbrev=False,
            help="print the recorded decisions of sessions, without any argument",
        )
    )
    commands.add_parser(
        "mcp-hash",
        allow_abbrev=False,
        help="print the descriptor hash of one MCP tool object read as JSON on standard input",
    )
    return commands


def _add_why_parser(subparsers: _SubparserFactory) -> None:
    parser = subparsers.add_parser(
        "why", allow_abbrev=False, help="print a recorded decision from the session audit chains"
    )
    why.add_arguments(parser)
    parser.set_defaults(harness_command="why")


def register(subparsers: _SubparserFactory) -> argparse.ArgumentParser:
    """Add ``harness`` and the top-level ``why``; the ``harness`` parser is returned."""
    parser = subparsers.add_parser(
        "harness", allow_abbrev=False, help="launcher and sandbox profile for coding-agent sessions"
    )
    add_arguments(parser)
    _add_why_parser(subparsers)
    return parser


def _platform(deps: HarnessDeps) -> Platform:
    if deps.platform is not None:
        return deps.platform
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform.startswith("linux"):
        return "linux"
    raise HarnessError(
        f"platform {sys.platform!r} has no sandbox profile",
        remedy="run on macOS or Linux",
    )


@dataclass(frozen=True)
class _Locations:
    user_home: str
    workspace: str
    home: str


def _locations(args: argparse.Namespace, deps: HarnessDeps) -> _Locations:
    """Resolve and check the user home, the workspace and the harness home."""
    user_home = os.path.realpath(deps.user_home)
    workspace = check_workspace_root(
        resolve_dir(str(args.workspace), what="workspace"), user_home=user_home
    )
    home = resolve_harness_home(
        explicit=deps.harness_home, environ=deps.environ, user_home=user_home
    )
    refuse_unsafe_home(
        home,
        workspace=workspace,
        user_home=user_home,
        environ=deps.environ,
        allow_temp_home=deps.allow_temp_home,
    )
    return _Locations(user_home=user_home, workspace=workspace, home=home)


def _real_account_home(deps: HarnessDeps) -> str | None:
    return os.path.realpath(deps.account_home) if deps.account_home is not None else None


def _private_places(deps: HarnessDeps, where: _Locations) -> list[str]:
    """The homes and the harness home; an account without a home of its own may have ``/``."""
    places = (where.user_home, _real_account_home(deps), where.home)
    return [path for path in places if path is not None and path != "/"]


@contextmanager
def _session_temp(
    deps: HarnessDeps, where: _Locations, platform: Platform
) -> Generator[SessionTemp]:
    made = session_temp(
        platform=platform,
        environ=deps.environ,
        harness_home=where.home,
        private=[*_private_places(deps, where), where.workspace],
        tell=lambda line: say(line, deps.stderr),
    )
    with orderly_stop(), made as temp:
        yield temp


def _generate(
    *,
    loaded: LoadedManifest,
    profile_name: str,
    platform: Platform,
    where: _Locations,
    toolchain: tuple[str, ...],
    claude: ClaudeBinary,
    temp: str,
    deps: HarnessDeps,
) -> SandboxProfile:
    select_profile(loaded.manifest, profile_name)
    account = _real_account_home(deps)
    git_dirs = resolve_git_dirs(where.workspace, environ=deps.environ)
    return build_profile(
        ProfileInputs(
            manifest=loaded.manifest,
            manifest_digest=loaded.source.digest,
            profile_name=profile_name,
            platform=platform,
            workspace_root=where.workspace,
            harness_home=where.home,
            user_home=where.user_home,
            account_home=account,
            toolchain_dirs=toolchain,
            system_reads=discover_system_reads(
                platform=platform,
                path_env=deps.environ.get("PATH", ""),
                private=_private_places(deps, where),
                workspace=where.workspace,
                view=deps.fs,
                agent=claude.path,
            ),
            agent_temp=session_temp_reads(platform, temp),
            git_dir=git_dirs.git_dir,
            git_common_dir=git_dirs.common_dir,
        ),
        deps.fs,
    )


def _init(args: argparse.Namespace, deps: HarnessDeps) -> int:
    if deps.probe_runner is None:
        say("crossguard harness init: no probe runner is configured", deps.stderr)
        return EXIT_REFUSED
    if deps.locate_claude is None:
        say("crossguard harness init: no claude locator is configured", deps.stderr)
        return EXIT_REFUSED
    if deps.reachability is None:
        say("crossguard harness init: no reachability check is configured", deps.stderr)
        return EXIT_REFUSED
    platform = _platform(deps)
    where = _locations(args, deps)
    ensure_private_dir(where.home)
    with _session_temp(deps, where, platform) as temp:
        return _init_with(
            args,
            deps,
            where,
            platform,
            temp,
            runner=deps.probe_runner,
            locate=deps.locate_claude,
            reachability=deps.reachability,
        )


def _init_with(
    args: argparse.Namespace,
    deps: HarnessDeps,
    where: _Locations,
    platform: Platform,
    temp: SessionTemp,
    *,
    runner: ProbeRunner,
    locate: Callable[[Mapping[str, str], str], ClaudeBinary],
    reachability: HostReachability,
) -> int:
    profile_name: str = args.profile
    loaded = load_manifest(where.workspace, ref=args.manifest_ref, environ=deps.environ)
    toolchain = discover_toolchain_dirs(
        user_home=where.user_home, extra=tuple(args.toolchain_dir), fs=deps.fs
    )
    claude = locate(deps.environ, where.workspace)
    check_version_floor(claude.version)
    profile = _generate(
        loaded=loaded,
        profile_name=profile_name,
        platform=platform,
        where=where,
        toolchain=toolchain,
        claude=claude,
        temp=temp.path,
        deps=deps,
    )
    opened = opened_directories(profile)
    token = new_root_session()
    session = create_session_dir(where.home, token)
    try:
        write_session_files(session, profile, include_probe_variant=True)
        digests = compute_digests(profile)
        with planted_file(token, opened=opened, directories=deps.plant_dirs) as planted:
            plan = build_probe_plan(
                profile,
                token=token,
                session_dir=session.path,
                fs=deps.fs,
                planted=planted,
            )
            # Computed here, outside any sandbox: a refusal inside the session shows nothing when
            # the host cannot be reached from outside it.
            hosts = sorted({p.network_host for p in plan.probes if p.network_host is not None})
            reachable = {host: reachability.reachable(host) for host in hosts}
            observations = runner.run(
                plan,
                ProbeLaunch(
                    claude_path=claude.path,
                    claude_version=claude.version_text,
                    settings_path=session.probe_settings_path,
                    mcp_config_path=session.mcp_config_path,
                    workspace=where.workspace,
                    env=build_session_environment(
                        deps.environ, root_session=token, temp=temp.path
                    ).env,
                    # Bash alone: the probe settings hold no Read deny rules, so the session gets no
                    # tool that those rules would have covered.
                    tools=PROBE_TOOLS,
                ),
            )
        results = evaluate(plan, observations, reachable=reachable)
    finally:
        shutil.rmtree(session.path, ignore_errors=True)
    own = _user_settings(deps, where, platform, profile)
    by_user = _opened_by_user(deps, where, own)
    _print_report(
        deps.stdout,
        workspace=where.workspace,
        loaded=loaded,
        profile_name=profile_name,
        claude=claude,
        profile=profile,
        plan=plan,
        results=results,
        notices=[
            *(() if temp.note is None else (temp.note,)),
            *_closed_notices(deps, where, profile, claude.path, own),
        ],
        opened_by_user=by_user,
    )
    if all_passed(results) and not observations.session_issues:
        record = InstallRecord(
            record_version=1,
            workspace_root=where.workspace,
            workspace_id=workspace_id(where.workspace),
            profile_name=profile_name,
            manifest_ref=loaded.source.ref,
            manifest_commit=loaded.source.commit,
            manifest_digest=loaded.source.digest,
            toolchain_dirs=toolchain,
            platform=platform,
            sandbox_digest=digests.sandbox_digest,
            expansion_digest=digests.expansion_digest,
            claude_path=claude.path,
            claude_version=claude.version_text,
            created_at=deps.clock().strftime("%Y-%m-%dT%H:%M:%SZ"),
            probes=results,
        )
        say(f"install record: {write_install_record(where.home, record)}", deps.stdout)
        return EXIT_OK
    _report_failures(results, observations.session_issues, deps.stderr, opened_by_user=by_user)
    if platform == "linux" and deps.sandbox_advice is not None:
        for line in deps.sandbox_advice(deps.environ, where.workspace):
            say(line, deps.stderr)
    return EXIT_PROBES_FAILED


def _closed_notices(
    deps: HarnessDeps, where: _Locations, profile: SandboxProfile, agent: str, own: UserSettings
) -> list[str]:
    """What a person may miss in a session, with the option that opens it."""
    path_env = deps.environ.get("PATH", "")
    opened = opened_directories(profile)
    lines: list[str] = []
    closed = closed_path_entries(path_env, opened=opened, view=deps.fs)
    if closed:
        lines.append(CLOSED_PATH_NOTICE.format(", ".join(closed)))

    def may_open(directory: str) -> bool:
        return may_be_advised(
            directory,
            user_home=where.user_home,
            harness_home=where.home,
            account_home=_real_account_home(deps),
        )

    programs = closed_programs(
        path_env,
        opened=opened,
        writable=[*writable_directories(profile), AGENT_WRITES, *own.writes],
        may_open=may_open,
        view=deps.fs,
        agent=agent,
    )
    lines += [f"on PATH, but it cannot be listed: {path}" for path in programs.unlisted]
    advised = programs.by_directory
    count = sum(map(len, advised.values())) + len(programs.no_advice)
    if count:
        lines.append(CLOSED_PROGRAMS_NOTICE.format(count))
    for directory, names in list(advised.items())[:ADVISED_DIRECTORIES]:
        lines.append(
            f"  --toolchain-dir {shlex.quote(directory)} opens {listing(names, NAMED_PROGRAMS)}"
        )
    if len(advised) > ADVISED_DIRECTORIES:
        lines.append(f"  and {len(advised) - ADVISED_DIRECTORIES} more directories")
    if programs.no_advice:
        lines.append(NO_ADVICE_NOTICE.format(listing(programs.no_advice, NAMED_PROGRAMS)))
    if timezone_is_lost(deps.environ):
        lines.append(LOST_TIMEZONE_NOTICE)
    return lines


def _user_settings(
    deps: HarnessDeps, where: _Locations, platform: Platform, profile: SandboxProfile
) -> UserSettings:
    return read_user_settings(
        platform=platform,
        environ=deps.environ,
        user_home=where.user_home,
        workspace=where.workspace,
        opened=opened_directories(profile),
    )


def _opened_by_user(deps: HarnessDeps, where: _Locations, own: UserSettings) -> str | None:
    """What the person's own settings open although the profile closes it, or may open."""
    path = user_settings_path(deps.environ, where.user_home)
    if own.problem is not None:
        return f"{path} is not understood ({own.problem}), so it may open more"
    if not own.opens:
        return None
    return f"{path} opens {listing(own.opens, NAMED_ENTRIES, MAX_ADVISED_PATH)}"


def _print_report(
    stream: TextIO,
    *,
    workspace: str,
    loaded: LoadedManifest,
    profile_name: str,
    claude: ClaudeBinary,
    profile: SandboxProfile,
    plan: ProbePlan,
    results: Sequence[ProbeResult],
    notices: Sequence[str],
    opened_by_user: str | None,
) -> None:
    """What was anchored on, what is not enforced or not probed, and what each probe saw."""
    source = loaded.source
    say(f"workspace: {workspace}", stream)
    say(
        f"manifest: {source.ref} at {source.commit[:12]} (sha256 {source.digest[:16]}); "
        "the working-tree copy is not read",
        stream,
    )
    say(f"profile: {profile_name}", stream)
    say(f"claude: {claude.path} {claude.version_text}", stream)
    say(USER_SETTINGS_NOTICE, stream)
    say(PROJECT_SETTINGS_NOTICE, stream)
    notice = read_only_notice(select_profile(loaded.manifest, profile_name), profile_name)
    if notice is not None:
        say(notice, stream)
    for line in unmarked_tools_notices(select_profile(loaded.manifest, profile_name)):
        say(line, stream)
    for line in notices:
        say(line, stream)
    limits = profile.expansion.unenforced_for_new_files
    if not limits:
        say("unenforced_for_new_files: none", stream)
    for limit in limits:
        say(
            f"unenforced_for_new_files: {limit.rule_id.value} {limit.pattern}: {limit.reason}",
            stream,
        )
    for entry in plan.unprobed:
        say(f"not probed: {entry}", stream)
    for result in results:
        if result.outcome is ProbeOutcome.PASS:
            also = _by_user(result, opened_by_user)
            say(f"probe {result.probe_id}: observed {result.expected.value}{also}", stream)


def _by_user(result: ProbeResult, opened_by_user: str | None) -> str:
    """The end of the line about the closed places when the person's own settings open one."""
    if opened_by_user is None or result.probe_id != READ_DENY_OUTSIDE_PROBE:
        return ""
    return f", but {opened_by_user}"


def _report_failures(
    results: Sequence[ProbeResult],
    session_issues: Sequence[str],
    stream: TextIO,
    *,
    opened_by_user: str | None,
) -> None:
    for result in results:
        if result.outcome is not ProbeOutcome.PASS:
            also = _by_user(result, opened_by_user)
            say(
                f"probe {result.probe_id}: {result.outcome.value} - {result.detail}{also}",
                stream,
            )
    for issue in session_issues:
        say(f"session: {issue}", stream)
    say("no install record written", stream)


def _discard(session: SessionDir) -> None:
    shutil.rmtree(session.path, ignore_errors=True)


@dataclass(frozen=True)
class _Installed:
    claude: ClaudeBinary
    loaded: LoadedManifest
    profile: SandboxProfile


def _init_command(where: _Locations, profile_name: str) -> str:
    return f"crossguard harness init --profile {profile_name} --workspace {where.workspace}"


def _recorded(where: _Locations, profile_name: str) -> InstallRecord:
    record = read_install_record(where.home, where.workspace, profile_name)
    if record is None:
        raise HarnessError(
            f"no install record for workspace {where.workspace} and profile {profile_name}",
            remedy=f"run `{_init_command(where, profile_name)}`",
        )
    return record


def _installed(
    deps: HarnessDeps,
    locate: Callable[[Mapping[str, str], str], ClaudeBinary],
    where: _Locations,
    profile_name: str,
    record: InstallRecord,
    temp: SessionTemp,
) -> _Installed:
    """The profile as it is generated now, refused unless it is the one ``init`` probed."""
    if temp.note is not None:
        say(temp.note, deps.stderr)
    claude = locate(deps.environ, where.workspace)
    # The manifest as the default branch holds it now, never the working-tree copy (D-26).
    loaded = load_manifest(where.workspace, ref=record.manifest_ref, environ=deps.environ)
    profile = _generate(
        loaded=loaded,
        profile_name=profile_name,
        platform=_platform(deps),
        where=where,
        toolchain=record.toolchain_dirs,
        claude=claude,
        temp=temp.path,
        deps=deps,
    )
    refusals = install_refusals(
        record, claude=claude, sandbox_digest=compute_digests(profile).sandbox_digest
    )
    if refusals:
        raise HarnessError(
            "; ".join(refusals), remedy=f"run `{_init_command(where, profile_name)}` again"
        )
    opened = _opened_by_user(deps, where, _user_settings(deps, where, _platform(deps), profile))
    if opened is not None:
        say(f"closed by the profile, but {opened}", deps.stderr)
    return _Installed(claude=claude, loaded=loaded, profile=profile)


def _git_is_closed(profile: SandboxProfile, git_place: GitPlace) -> bool:
    """Read from the settings the session gets, so it follows when the profile opens them."""
    settings = render_settings(profile)
    return all(
        closed_to_commands(settings, directory)
        for directory in (git_place.git_dir, git_place.common_dir)
    )


def _run_command(args: argparse.Namespace, deps: HarnessDeps, facts: SessionFacts) -> int:
    if deps.locate_claude is None:
        say("crossguard harness run: no claude locator is configured", deps.stderr)
        return EXIT_REFUSED
    if deps.spawn is None:
        say("crossguard harness run: no launcher is configured", deps.stderr)
        return EXIT_REFUSED
    if deps.locate_opa is None:
        say("crossguard harness run: no opa locator is configured", deps.stderr)
        return EXIT_REFUSED
    if deps.pdp_service is None:
        say("crossguard harness run: no policy decision point is configured", deps.stderr)
        return EXIT_REFUSED
    if deps.proxy_service is None:
        say("crossguard harness run: no MCP proxy is configured", deps.stderr)
        return EXIT_REFUSED
    profile_name: str = args.profile
    where = _locations(args, deps)
    passthrough = validate_passthrough(args.claude_args)
    headless = is_headless(passthrough)
    unattended: bool = args.unattended
    if unattended and not headless:
        raise HarnessError(
            "--unattended is for a session that nobody watches",
            remedy="add `-- -p PROMPT`, or leave --unattended out",
        )
    record = _recorded(where, profile_name)
    with _session_temp(deps, where, _platform(deps)) as temp:
        installed = _installed(deps, deps.locate_claude, where, profile_name, record, temp)
        claude, loaded, profile = installed.claude, installed.loaded, installed.profile
        opa_path = deps.locate_opa(deps.environ, where.workspace)
        if opa_path is None:
            raise HarnessError(
                "opa was not found on PATH entries outside the workspace",
                remedy="install OPA 1.x, for example `brew install opa`",
            )
        policy_dir = check_policy_dir(
            deps.policy_dir or default_policy_dir(), workspace_root=where.workspace
        )
        check_harness_outside_workspace(
            where.workspace,
            python=deps.python,
            package_dir=os.path.dirname(os.path.realpath(__file__)),
            policy_dir=policy_dir,
        )
        git_path = find_executable(
            "git", path_env=deps.environ.get("PATH", ""), workspace=where.workspace
        )
        path_env = deps.environ.get("PATH", "")
        gitleaks_path = find_executable("gitleaks", path_env=path_env, workspace=where.workspace)
        gh_path = find_executable("gh", path_env=path_env, workspace=where.workspace)
        docker_path = find_executable("docker", path_env=path_env, workspace=where.workspace)
        git_place = find_git_place(where.workspace, environ=deps.environ)
        mode = PolicyMode.AUDIT_ONLY if args.audit_only else PolicyMode.ENFORCE
        token = new_root_session()
        ensure_private_dir(where.home)
        session = create_session_dir(where.home, token)
        try:
            policy = prepare_policy_session(
                session=session,
                workspace=where.workspace,
                manifest=loaded.manifest,
                manifest_digest=loaded.source.digest,
                profile_name=profile_name,
                root_session=token,
                mode=mode,
                headless=headless,
                policy_dir=policy_dir,
                opa_path=opa_path,
                git_path=git_path,
                git_place=git_place,
                python=deps.python,
                resumed=resumes_conversation(passthrough),
                git_is_closed=_git_is_closed(profile, git_place),
            )
            session_dir = policy.pdp_config.session_dir
            proxy = prepare_proxy_session(
                session=session,
                workspace=where.workspace,
                manifest=loaded.manifest,
                manifest_digest=loaded.source.digest,
                profile_name=profile_name,
                root_session=token,
                user_home=where.user_home,
                harness_home=where.home,
                git_dir=git_place.git_dir,
                git_common_dir=git_place.common_dir,
                git_place=git_place,
                git_path=git_path,
                gitleaks_path=gitleaks_path,
                gh_path=gh_path,
                docker_path=docker_path,
            )
            # Only --unattended accepts in advance what the agent would ask a person about. The hook
            # and the policy decide before that in either case (D-18).
            write_session_files(
                session,
                profile,
                include_probe_variant=False,
                unattended=unattended,
                hooks=policy.hooks,
                mcp_config=proxy_registration(deps.python, session_dir),
            )
            service = deps.pdp_service(
                PdpServiceSpec(
                    python=deps.python,
                    session_dir=policy.pdp_config.session_dir,
                    policy_dir=policy_dir,
                    socket_path=session.socket_path,
                )
            )
            proxy_service = deps.proxy_service(
                ProxyServiceSpec(
                    python=deps.python,
                    session_dir=session_dir,
                    socket_path=os.path.join(session_dir, PROXY_SOCKET_NAME),
                    upstream_servers=len(proxy.mcp_servers),
                    environ=deps.environ,
                )
            )
            scanner_note = (
                "gitleaks found" if gitleaks_path else "gitleaks not found: every push is refused"
            )
            plan = build_launch_plan(
                claude=claude,
                session=session,
                workspace=where.workspace,
                allowed_tools=profile.intent.allowed_tools,
                passthrough=passthrough,
                environ=deps.environ,
                root_session=token,
                temp=temp.path,
                hooks_registered=True,
                mcp_proxy=True,
                services=(service, proxy_service),
                proxy_detail=(
                    f"crossguard server; 5 git tools; {len(proxy.mcp_servers)} upstream servers "
                    f"declared; {scanner_note}"
                ),
                hooks_detail=(
                    f"PreToolUse on every tool; policy {policy.pdp_config.policy_bundle_version}; "
                    f"mode {mode.value}; {'headless' if headless else 'interactive'}"
                ),
            )
        except Exception:
            _discard(session)
            raise
        notice = read_only_notice(select_profile(loaded.manifest, profile_name), profile_name)
        if notice is not None:
            say(f"crossguard harness run: {notice}", deps.stderr)
        # The session directory is kept: the taint store and the audit logs are in it.
        facts.mode, facts.unattended = mode.value, unattended
        facts.planned(plan)
        facts.exit_status = deps.spawn(plan)
        return facts.exit_status


def _run_with_report(args: argparse.Namespace, deps: HarnessDeps) -> int:
    path = None if args.report is None else check_report_path(args.report)
    facts = SessionFacts()
    try:
        return _run_command(args, deps, facts)
    except HarnessError as exc:
        facts.reason = exc.message
        raise
    except Exception as exc:
        facts.reason = f"unexpected {type(exc).__name__}"
        raise
    finally:
        if path is not None:
            write_report(path, facts)


def _exec(args: argparse.Namespace, deps: HarnessDeps) -> int:
    """Print one JSON object; 0 when the program ran, whatever its own exit status."""
    if deps.locate_claude is None:
        say("crossguard harness exec: no claude locator is configured", deps.stderr)
        return EXIT_REFUSED
    program = tuple(args.program)
    exec_command(program, timeout_s=args.timeout)
    where = _locations(args, deps)
    record = _recorded(where, args.profile)
    with _session_temp(deps, where, _platform(deps)) as temp:
        installed = _installed(deps, deps.locate_claude, where, args.profile, record, temp)
        token = new_root_session()
        session = create_session_dir(where.home, token)
        try:
            write_session_files(session, installed.profile, include_probe_variant=True)
            result = deps.run_in_sandbox(
                program,
                ProbeLaunch(
                    claude_path=installed.claude.path,
                    claude_version=installed.claude.version_text,
                    settings_path=session.probe_settings_path,
                    mcp_config_path=session.mcp_config_path,
                    workspace=where.workspace,
                    env=build_session_environment(
                        deps.environ, root_session=token, temp=temp.path
                    ).env,
                    tools=PROBE_TOOLS,
                ),
                timeout_s=args.timeout,
            )
        finally:
            _discard(session)
    print(json.dumps(asdict(result), sort_keys=True), file=deps.stdout)
    return EXIT_OK if result.status == EXEC_COMPLETED else EXIT_NOT_RUN


def _replay(args: argparse.Namespace, deps: HarnessDeps) -> int:
    """One JSON object per call, then one with the report of the session."""
    calls = read_calls(deps.stdin if args.calls == "-" else Path(args.calls))
    facts = SessionFacts()
    session_args = argparse.Namespace(
        profile=args.profile,
        workspace=args.workspace,
        audit_only=args.audit_only,
        unattended=True,
        claude_args=replay_arguments(calls),
    )
    with ScriptedModel(calls) as model, tempfile.TemporaryFile("w+", encoding="utf-8") as output:

        def spawn(plan: LaunchPlan) -> int:
            env = model.environment(plan.env)
            return deps.spawn_captured(replace(plan, env=env), output)

        _run_command(session_args, replace(deps, spawn=spawn), facts)
        output.seek(0)
        stream = collect_stream(output)
    rows = call_outcomes(calls, stream, facts.decisions(), facts.servers())
    for row in rows:
        print(json.dumps(asdict(row), sort_keys=True), file=deps.stdout)
    # The agent's output also shows faults that left no file, such as a hook that never started.
    faults = sum(row.outcome == HARNESS_ERROR for row in rows)
    report = build_report(facts, seen_faults=faults)
    print(json.dumps({"session": report}, sort_keys=True), file=deps.stdout)
    return EXIT_OK


def _mcp_hash(deps: HarnessDeps) -> int:
    """Print the descriptor hash of the tool object on standard input (D-07)."""
    text = deps.stdin.read(MCP_HASH_MAX_BYTES + 1)
    try:
        if len(text) > MCP_HASH_MAX_BYTES:
            raise ValueError("too large")
        digest = hash_tool_json(text)
    except ValueError:
        raise HarnessError(
            "the input is not one MCP tool object",
            remedy="pass one tool object from a tools/list answer",
        ) from None
    print(digest, file=deps.stdout)
    return EXIT_OK


def run(args: argparse.Namespace, deps: HarnessDeps | None = None) -> int:
    active = deps if deps is not None else default_deps()
    command: str = args.harness_command
    if command == "why":
        return why.run(args, active)
    try:
        if command == "init":
            return _init(args, active)
        if command == "run":
            return _run_with_report(args, active)
        if command == "exec":
            return _exec(args, active)
        if command == "replay":
            return _replay(args, active)
        if command == "decisions":
            return decisions.run(args, active)
        if command == "mcp-hash":
            return _mcp_hash(active)
        say(f"crossguard harness: unknown command {command!r}", active.stderr)
        return EXIT_REFUSED
    except HarnessError as exc:
        say(f"crossguard harness {command}: {exc.message}", active.stderr)
        if exc.remedy:
            say(f"  would change it: {exc.remedy}", active.stderr)
        return EXIT_REFUSED
    except ValidationError as exc:
        first = exc.errors()[0]["msg"] if exc.errors() else "invalid value"
        say(
            f"crossguard harness {command}: a generated value was refused: {first}",
            active.stderr,
        )
        say(
            "  would change it: use a workspace, harness home, home directory and TMPDIR whose "
            "paths hold no glob characters and no link",
            active.stderr,
        )
        return EXIT_REFUSED


def main_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="crossguard-harness", allow_abbrev=False)
    _add_why_parser(add_arguments(parser))
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    return run(main_parser().parse_args(argv))
