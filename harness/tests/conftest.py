"""Shared fixtures. Every test runs with HOME in a temporary directory (nothing real is touched)."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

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
