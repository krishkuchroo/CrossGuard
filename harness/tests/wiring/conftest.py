"""Fixtures for the wiring tests: a real session directory, a real PDP process, a hook runner."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from crossguard_contracts import Manifest, PolicyMode
from crossguard_harness.environment import ROOT_SESSION_VAR, new_root_session
from crossguard_harness.gitsource import find_git_place
from crossguard_harness.install import SessionDir, create_session_dir
from crossguard_harness.policy_bundle import default_policy_dir
from crossguard_harness.policy_session import (
    HOOK_MODULE,
    PdpService,
    PdpServiceSpec,
    PolicySession,
    prepare_policy_session,
)
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST

GitRunner = Callable[..., str]
HookRunner = Callable[[dict[str, object]], subprocess.CompletedProcess[str]]

HOOK_TIMEOUT = 20


@pytest.fixture
def opa_path() -> str:
    found = shutil.which("opa")
    if found is None:
        pytest.skip("opa binary not on PATH; install OPA 1.x")
    return found


@dataclass
class PolicyEnv:
    workspace: str
    token: str
    session: SessionDir
    policy: PolicySession
    service: PdpService
    run_hook: HookRunner

    def read_lines(self, name: str) -> list[str]:
        path = Path(self.session.path, name)
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


MakePolicyEnv = Callable[..., PolicyEnv]


@pytest.fixture
def make_policy_env(
    git_workspace: str, git: GitRunner, harness_home: str, opa_path: str
) -> Iterator[MakePolicyEnv]:
    """Start a real PDP over a real session directory; every PDP started here is stopped."""
    started: list[PdpService] = []

    def make(*, headless: bool = False, mode: PolicyMode = PolicyMode.ENFORCE) -> PolicyEnv:
        Path(git_workspace, "pyproject.toml").write_text("[project]\n", encoding="utf-8")
        git(git_workspace, "add", "pyproject.toml")
        git(git_workspace, "commit", "-q", "-m", "project")
        manifest = Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8"))
        token = new_root_session()
        session = create_session_dir(harness_home, token)
        policy_dir = default_policy_dir()
        policy = prepare_policy_session(
            session=session,
            workspace=git_workspace,
            manifest=manifest,
            manifest_digest="c" * 64,
            profile_name="default",
            root_session=token,
            mode=mode,
            headless=headless,
            policy_dir=policy_dir,
            opa_path=opa_path,
            git_path=shutil.which("git"),
            git_place=find_git_place(git_workspace, environ=os.environ),
            python=sys.executable,
        )
        service = PdpService.from_spec(
            PdpServiceSpec(
                python=sys.executable,
                session_dir=session.path,
                policy_dir=policy_dir,
                socket_path=session.socket_path,
            )
        )
        service.start()
        started.append(service)

        def run_hook(event: dict[str, object]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, "-I", "-m", HOOK_MODULE, "--session-dir", session.path],
                input=json.dumps(event),
                cwd=git_workspace,
                env={"PATH": os.environ["PATH"], ROOT_SESSION_VAR: token},
                capture_output=True,
                text=True,
                timeout=HOOK_TIMEOUT,
                check=False,
            )

        return PolicyEnv(git_workspace, token, session, policy, service, run_hook)

    yield make
    for service in started:
        service.stop()
