"""``crossguard harness``: the subcommands of the launcher.

The dispatcher in ``cli/`` owns the process; this module owns the subcommands and also
ships a console script, ``crossguard-harness``, so they can be used before it registers them.
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol, TextIO

from .base import HarnessError
from .claude import ClaudeBinary
from .environment import (
    DISABLE_AUTO_MEMORY_VAR,
    ROOT_SESSION_VAR,
    new_root_session,
    scrub_environment,
)
from .gitsource import load_manifest, resolve_git_dirs
from .install import InstallRecord, create_session_dir, workspace_id, write_install_record
from .paths import (
    check_workspace_root,
    ensure_private_dir,
    refuse_unsafe_home,
    resolve_dir,
    resolve_harness_home,
)
from .probes import (
    HostReachability,
    ProbeLaunch,
    ProbeResult,
    ProbeRunner,
    all_passed,
    build_probe_plan,
    evaluate,
)
from .profile import OS_FS, FsView, Platform, ProfileInputs, build_profile, select_profile
from .settings import compute_digests, write_session_files

EXIT_OK = 0
EXIT_PROBES_FAILED = 1
EXIT_REFUSED = 2


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class HarnessDeps:
    """Everything the subcommands reach outside the process through, so tests can inject it."""

    environ: Mapping[str, str]
    user_home: str
    harness_home: str | None = None
    allow_temp_home: bool = False
    platform: Platform | None = None
    fs: FsView = OS_FS
    probe_runner: ProbeRunner | None = None
    locate_claude: Callable[[Mapping[str, str], str], ClaudeBinary] | None = None
    reachability: HostReachability | None = None
    clock: Callable[[], datetime] = _utc_now
    stdout: TextIO = field(default_factory=lambda: sys.stdout)
    stderr: TextIO = field(default_factory=lambda: sys.stderr)


def default_deps() -> HarnessDeps:
    return HarnessDeps(environ=dict(os.environ), user_home=os.path.realpath(Path.home()))


def add_arguments(parser: argparse.ArgumentParser) -> None:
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


class _SubparserFactory(Protocol):
    def add_parser(
        self, name: str, *, allow_abbrev: bool, help: str
    ) -> argparse.ArgumentParser: ...


def register(subparsers: _SubparserFactory) -> argparse.ArgumentParser:
    parser = subparsers.add_parser(
        "harness", allow_abbrev=False, help="launcher and sandbox profile for coding-agent sessions"
    )
    add_arguments(parser)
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


def _init(args: argparse.Namespace, deps: HarnessDeps) -> int:
    if deps.probe_runner is None:
        print("crossguard harness init: no probe runner is configured", file=deps.stderr)
        return EXIT_REFUSED
    if deps.locate_claude is None:
        print("crossguard harness init: no claude locator is configured", file=deps.stderr)
        return EXIT_REFUSED
    profile_name: str = args.profile
    platform = _platform(deps)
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
    ensure_private_dir(home)
    loaded = load_manifest(workspace, ref=args.manifest_ref, environ=deps.environ)
    select_profile(loaded.manifest, profile_name)
    git_dirs = resolve_git_dirs(workspace, environ=deps.environ)
    toolchain = tuple(
        resolve_dir(str(entry), what="toolchain directory") for entry in args.toolchain_dir
    )
    profile = build_profile(
        ProfileInputs(
            manifest=loaded.manifest,
            manifest_digest=loaded.source.digest,
            profile_name=profile_name,
            platform=platform,
            workspace_root=workspace,
            harness_home=home,
            user_home=user_home,
            toolchain_dirs=toolchain,
            git_dir=git_dirs.git_dir,
            git_common_dir=git_dirs.common_dir,
        ),
        deps.fs,
    )
    token = new_root_session()
    session = create_session_dir(home, token)
    try:
        write_session_files(session, profile, include_probe_variant=True)
        digests = compute_digests(profile)
        claude = deps.locate_claude(deps.environ, workspace)
        env = scrub_environment(deps.environ).env
        env[DISABLE_AUTO_MEMORY_VAR] = "1"
        env[ROOT_SESSION_VAR] = token
        plan = build_probe_plan(profile, token=token, session_dir=session.path, fs=deps.fs)
        tools = tuple(sorted({*profile.intent.allowed_tools, "Bash"}))
        observations = deps.probe_runner.run(
            plan,
            ProbeLaunch(
                claude_path=claude.path,
                claude_version=claude.version_text,
                settings_path=session.probe_settings_path,
                mcp_config_path=session.mcp_config_path,
                workspace=workspace,
                env=env,
                tools=tools,
            ),
        )
        reachable: dict[str, bool] = {}
        if deps.reachability is not None:
            hosts = {p.network_host for p in plan.probes if p.network_host is not None}
            reachable = {host: deps.reachability.reachable(host) for host in sorted(hosts)}
        results = evaluate(plan, observations, reachable=reachable)
    finally:
        shutil.rmtree(session.path, ignore_errors=True)
    if all_passed(results) and not observations.session_issues:
        record = InstallRecord(
            record_version=1,
            workspace_root=workspace,
            workspace_id=workspace_id(workspace),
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
        print(f"install record: {write_install_record(home, record)}", file=deps.stdout)
        return EXIT_OK
    _report_failures(results, observations.session_issues, deps.stderr)
    return EXIT_PROBES_FAILED


def _report_failures(
    results: Sequence[ProbeResult], session_issues: Sequence[str], stream: TextIO
) -> None:
    for result in results:
        if result.outcome.value != "pass":
            print(f"probe {result.probe_id}: {result.outcome.value} - {result.detail}", file=stream)
    for issue in session_issues:
        print(f"session: {issue}", file=stream)


def run(args: argparse.Namespace, deps: HarnessDeps | None = None) -> int:
    active = deps if deps is not None else default_deps()
    command: str = args.harness_command
    try:
        if command == "init":
            return _init(args, active)
        print(f"crossguard harness: unknown command {command!r}", file=active.stderr)
        return EXIT_REFUSED
    except HarnessError as exc:
        print(f"crossguard harness {command}: {exc.message}", file=active.stderr)
        if exc.remedy:
            print(f"  would change it: {exc.remedy}", file=active.stderr)
        return EXIT_REFUSED


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="crossguard-harness", allow_abbrev=False)
    add_arguments(parser)
    args = parser.parse_args(argv)
    return run(args)
