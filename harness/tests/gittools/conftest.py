"""Fixtures for the git tool tests: a bare origin, a clone, a scripted PDP and scanner."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from crossguard_harness.git_ops import SCAN_CLEAN, GitRunner, ScanOutcome, SecretScanner
from crossguard_harness.git_tools import GitTools, GitToolsSettings
from crossguard_harness.proxy_policy import (
    PROXY_AUDIT_LOG_NAME,
    ProxyAudit,
    ProxyPolicyClient,
    open_proxy_audit,
)
from crossguard_testkit import FakePDP
from crossguard_testkit.fake_pdp import Rule

GitCommand = Callable[..., str]

ROOT_SESSION = "r" * 32
MANIFEST_DIGEST = "1" * 64
CLEAN = ScanOutcome(True, SCAN_CLEAN)


class FakeScanner:
    """Answers with a fixed outcome and keeps the patches it was given."""

    def __init__(self, outcome: ScanOutcome = CLEAN) -> None:
        self.outcome = outcome
        self.patches: list[bytes] = []

    def scan(self, patch: bytes) -> ScanOutcome:
        self.patches.append(patch)
        return self.outcome


@dataclass(frozen=True)
class Repos:
    origin: Path
    work: Path
    session_dir: Path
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
def repos(real_tmp: Path, git: GitCommand) -> Repos:
    """``origin.git`` (bare) holds ``main``; ``work`` has ``feature/x`` one commit ahead."""
    origin = real_tmp / "origin.git"
    work = real_tmp / "work"
    session_dir = real_tmp / "session"
    session_dir.mkdir()
    work.mkdir()
    git(real_tmp, "init", "-q", "--bare", "-b", "main", str(origin))
    git(work, "init", "-q", "-b", "main")
    (work / "README.md").write_text("hello\n", encoding="utf-8")
    git(work, "add", "README.md")
    git(work, "commit", "-q", "-m", "first")
    git(work, "remote", "add", "origin", str(origin))
    git(work, "push", "-q", "origin", "main")
    git(work, "checkout", "-q", "-b", "feature/x")
    (work / "feature.txt").write_text("a feature\n", encoding="utf-8")
    git(work, "add", "feature.txt")
    git(work, "commit", "-q", "-m", "feature")
    return Repos(origin=origin, work=work, session_dir=session_dir, git=git)


@dataclass(frozen=True)
class Rig:
    tools: GitTools
    pdp: FakePDP
    scanner: SecretScanner
    repos: Repos
    runner: GitRunner
    audit: ProxyAudit

    def audit_lines(self) -> list[str]:
        path = self.repos.session_dir / PROXY_AUDIT_LOG_NAME
        if not path.exists():
            return []
        return path.read_text(encoding="utf-8").splitlines()

    def audit_events(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.audit_lines()]


RigFactory = Callable[..., Rig]


@pytest.fixture
def make_rig(repos: Repos, isolated_home: Path) -> RigFactory:
    def make(
        *,
        rules: Sequence[Rule] = (),
        scanner: SecretScanner | None = None,
        protected_files: tuple[str, ...] = ("pyproject.toml",),
        human_approval_paths: tuple[str, ...] = ("app/auth/**",),
        secret_paths: tuple[str, ...] = (".env",),
        secrets: tuple[str, ...] = (),
    ) -> Rig:
        git_path = shutil.which("git")
        assert git_path is not None
        environ = {"PATH": os.environ["PATH"], "HOME": str(isolated_home)}
        runner = GitRunner(git_path, str(repos.work), environ=environ)
        pdp = FakePDP(list(rules))
        policy = ProxyPolicyClient(
            pdp, root_session=ROOT_SESSION, profile="default", manifest_digest=MANIFEST_DIGEST
        )
        audit = open_proxy_audit(
            str(repos.session_dir),
            root_session=ROOT_SESSION,
            workspace_root=str(repos.work),
            secrets=lambda: secrets,
        )
        used = scanner if scanner is not None else FakeScanner()
        tools = GitTools(
            GitToolsSettings(
                workspace=str(repos.work),
                protected_files=protected_files,
                human_approval_paths=human_approval_paths,
                secret_paths=secret_paths,
            ),
            policy=policy,
            audit=audit,
            runner=runner,
            scanner=used,
        )
        return Rig(tools, pdp, used, repos, runner, audit)

    return make


@pytest.fixture
def opa_path() -> str:
    found = shutil.which("opa")
    if found is None:
        pytest.skip("opa binary not on PATH; install OPA 1.x to run the policy tests")
    return found


@pytest.fixture
def gitleaks_path() -> str:
    found = shutil.which("gitleaks")
    if found is None:
        pytest.skip("gitleaks binary not on PATH; install gitleaks 8.x to run the scan tests")
    return found


@pytest.fixture
def policy_dir() -> str:
    return str(Path(__file__).resolve().parents[3] / "policy")
