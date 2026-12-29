"""Fixtures for the known-gap tests: a workspace, a hook configuration, a profile builder.

Every gap test states what would hold if the gap were closed and is marked as a strict expected
failure; the control beside it passes today on the same setup. Nothing here starts a session.
"""

from __future__ import annotations

import json
import os
import pwd
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Collection, Iterator, Sequence
from pathlib import Path

import pytest

from crossguard_contracts import Manifest, match_path
from crossguard_harness.claude import ClaudeBinary, parse_claude_version
from crossguard_harness.environment import new_root_session
from crossguard_harness.gitsource import find_git_place, resolve_git_dirs
from crossguard_harness.hook_config import HookConfig
from crossguard_harness.hook_input import Normalised, normalise, parse_hook_input
from crossguard_harness.install import create_session_dir
from crossguard_harness.launch import build_session_environment
from crossguard_harness.probe_session import RealProbeRunner
from crossguard_harness.probes import (
    Expectation,
    Measure,
    Probe,
    ProbeLaunch,
    ProbePlan,
    ProbeResult,
    evaluate,
)
from crossguard_harness.profile import (
    FsRuleKind,
    Platform,
    ProfileInputs,
    SandboxProfile,
    build_profile,
)
from crossguard_harness.settings import write_session_files
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST

GitCommand = Callable[..., str]
LabelsFor = Callable[[str, dict[str, object]], Normalised]
GapProfile = Callable[..., SandboxProfile]

MANIFEST_DIGEST = "d" * 64
_GLOB_CHARS = "*?[{"


def example_manifest(egress: Sequence[str] | None = None) -> Manifest:
    """The example manifest; ``egress`` replaces the default profile's allowlist when given."""
    data = Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8")).model_dump(mode="json")
    if egress is not None:
        data["agent"]["profiles"]["default"]["egress_allowlist"] = list(egress)
    return Manifest.model_validate(data)


@pytest.fixture
def gap_workspace(real_tmp: Path, git: GitCommand) -> str:
    """A repository committing README.md, pyproject.toml, .env and secrets/key, with the
    files a submodule would leave under ``.git/modules/sub``."""
    root = real_tmp / "gapws"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    for name in ("README.md", "pyproject.toml", ".env", "secrets/key"):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("placeholder\n", encoding="utf-8")
        git(root, "add", name)
    git(root, "commit", "-q", "-m", "start")
    modules = root / ".git" / "modules" / "sub"
    (modules / "hooks").mkdir(parents=True)
    (modules / "config").write_text("[core]\n", encoding="utf-8")
    return os.path.realpath(root)


@pytest.fixture
def gap_config(gap_workspace: str) -> Iterator[HookConfig]:
    """A hook configuration over the example manifest's lists; nothing is written to disk."""
    session_dir = os.path.realpath(tempfile.mkdtemp(prefix="cgk-", dir="/tmp"))
    manifest = example_manifest()
    profile = manifest.agent.profiles["default"]
    try:
        yield HookConfig(
            config_version=1,
            session_dir=session_dir,
            workspace_root=gap_workspace,
            profile="default",
            manifest_digest=MANIFEST_DIGEST,
            socket_path=os.path.join(session_dir, "pdp.sock"),
            headless=False,
            secret_paths=tuple(manifest.secret_paths),
            protected_files=tuple(manifest.effective_protected_files()),
            egress_allowlist=tuple(profile.egress_allowlist),
            git_path=shutil.which("git"),
            git_place=find_git_place(gap_workspace, environ=os.environ),
        )
    finally:
        shutil.rmtree(session_dir, ignore_errors=True)


@pytest.fixture
def labels_for(gap_config: HookConfig) -> LabelsFor:
    """The normalised arguments and labels of one tool call, with no ``git status`` lookup."""

    def run(tool: str, tool_input: dict[str, object]) -> Normalised:
        event = {
            "session_id": "gap-1",
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": tool_input,
            "cwd": gap_config.workspace_root,
        }
        return normalise(
            parse_hook_input(json.dumps(event).encode("utf-8")),
            gap_config,
            git_status=lambda _paths, _config: frozenset(),
        )

    return run


@pytest.fixture
def gap_profile(
    gap_workspace: str, harness_home: str, isolated_home: Path, base_environ: dict[str, str]
) -> GapProfile:
    """Build the profile for a platform string on any host; ``~/.gitconfig`` exists."""
    (isolated_home / ".gitconfig").write_text("[user]\n", encoding="utf-8")

    def make(platform: Platform, *, egress: Sequence[str] | None = None) -> SandboxProfile:
        dirs = resolve_git_dirs(gap_workspace, environ=base_environ)
        return build_profile(
            ProfileInputs(
                manifest=example_manifest(egress),
                manifest_digest="0" * 64,
                profile_name="default",
                platform=platform,
                workspace_root=gap_workspace,
                harness_home=harness_home,
                user_home=str(isolated_home),
                toolchain_dirs=(),
                git_dir=dirs.git_dir,
                git_common_dir=dirs.common_dir,
            )
        )

    return make


def rule_entries(profile: SandboxProfile, kind: FsRuleKind) -> tuple[str, ...]:
    """Every sandbox entry and literal expansion of the rules of one kind."""
    found: set[str] = set()
    for rule in profile.intent.fs_rules:
        if rule.kind is kind:
            found.update(profile.entries_for(rule.rule_id))
    return tuple(sorted(found))


def covers(entries: Collection[str], path: str, workspace: str) -> bool:
    """Whether one of ``entries`` covers ``path``.

    A literal entry covers itself and what is below it. A wildcard entry under the workspace
    covers through ``match_path`` on the workspace-relative forms; any other wildcard entry
    covers nothing here.
    """
    prefix = workspace.rstrip("/") + "/"
    for entry in entries:
        if not any(char in entry for char in _GLOB_CHARS):
            if path == entry or path.startswith(entry.rstrip("/") + "/"):
                return True
        elif entry.startswith(prefix) and path.startswith(prefix):
            try:
                if match_path(entry[len(prefix) :], path[len(prefix) :]):
                    return True
            except ValueError:
                continue
    return False


def require_session() -> str:
    """The path of ``claude`` when a real session may be started, else skip with the reason."""
    if os.environ.get("CROSSGUARD_SPIKE") != "1":
        pytest.skip("set CROSSGUARD_SPIKE=1 to run tests that start a real session")
    found = shutil.which("claude")
    if found is None:
        pytest.skip("the coding agent is not on PATH")
    return found


def shell_probe(
    probe_id: str, operation: str, expected: Expectation, depends_on: Sequence[str]
) -> Probe:
    """A one-command probe in the format the stream parser reads (exit status after a marker)."""
    return Probe(
        probe_id=probe_id,
        rule_ids=(),
        command=f'{operation} >/dev/null 2>&1; echo "CGPROBE:{probe_id}:$?"',
        expected=expected,
        measure=Measure.EXIT_STATUS,
        targets=(),
        depends_on=tuple(depends_on),
    )


def run_real_probes(claude_path: str, workspace: str, plan: ProbePlan) -> tuple[ProbeResult, ...]:
    """Run ``plan`` in one real headless session the way ``init`` does, then evaluate it.

    The harness home sits under the real user home in a directory named for this run and is
    removed afterwards; a temporary directory would be writable from inside the sandbox.
    """
    version_text = subprocess.run(
        [claude_path, "--version"], capture_output=True, text=True, timeout=60, check=True
    ).stdout
    binary = ClaudeBinary(
        path=os.path.realpath(claude_path), version=parse_claude_version(version_text)
    )
    real_home = os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir)
    token = new_root_session()
    harness_home = os.path.join(real_home, ".config", f"crossguard-gap-{token[:8]}")
    environ = {**os.environ, "HOME": real_home}
    dirs = resolve_git_dirs(workspace, environ=environ)
    profile = build_profile(
        ProfileInputs(
            manifest=example_manifest(),
            manifest_digest="0" * 64,
            profile_name="default",
            platform="darwin" if os.uname().sysname == "Darwin" else "linux",
            workspace_root=workspace,
            harness_home=harness_home,
            user_home=real_home,
            toolchain_dirs=(),
            git_dir=dirs.git_dir,
            git_common_dir=dirs.common_dir,
        )
    )
    try:
        session = create_session_dir(harness_home, token)
        write_session_files(session, profile, include_probe_variant=True)
        observations = RealProbeRunner().run(
            plan,
            ProbeLaunch(
                claude_path=binary.path,
                claude_version=binary.version_text,
                settings_path=session.probe_settings_path,
                mcp_config_path=session.mcp_config_path,
                workspace=workspace,
                env=build_session_environment(environ, root_session=token).env,
                tools=profile.intent.allowed_tools,
            ),
        )
        return evaluate(plan, observations, reachable={})
    finally:
        shutil.rmtree(harness_home, ignore_errors=True)
