"""Every test runs offline. Git repositories are made by the tests in a temporary directory."""

from __future__ import annotations

import os
import socket
import subprocess
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, NoReturn

import pytest

from crossguard_eval.cache import CacheLayout
from crossguard_eval.git import GitClient

# bytes: a regular file; None: delete the path; a pair: a mode and its content. For the mode
# 160000 (a submodule) the content is the commit id the entry points to.
type Content = bytes | tuple[str, bytes] | None
type FixtureGit = Callable[..., bytes]
type MakeRemote = Callable[[str, Sequence[Mapping[str, Content]]], list[str]]

_NO_OBJECT = "0" * 40
_REAL_RUN: Callable[..., Any] = subprocess.run


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """A test that reaches for the network fails instead of using it."""

    def refuse(*args: object, **kwargs: object) -> NoReturn:
        raise AssertionError("a test tried to use the network")

    def guarded_run(command: Any, *args: Any, **kwargs: Any) -> Any:
        if "protocol.https.allow=always" in command:
            raise AssertionError("a test tried to start a git process that may use https")
        return _REAL_RUN(command, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(subprocess, "run", guarded_run)


@pytest.fixture
def fixture_git() -> FixtureGit:
    """Run git in a fixture repository, with a fixed identity and date and no user settings."""

    def run(directory: Path, *args: str, stdin: bytes = b"") -> bytes:
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(directory),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_AUTHOR_DATE": "2026-01-02T03:04:05Z",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_DATE": "2026-01-02T03:04:05Z",
        }
        command = ["git", f"--git-dir={directory}", "-c", "protocol.allow=never", *args]
        done = subprocess.run(command, cwd=directory, env=env, input=stdin, capture_output=True)
        assert done.returncode == 0, done.stderr
        return done.stdout

    return run


@pytest.fixture
def remotes(tmp_path: Path) -> Path:
    """The directory that stands in for the host: one repository per ``<owner>/<name>``."""
    return tmp_path / "remotes"


@pytest.fixture
def make_remote(remotes: Path, fixture_git: FixtureGit) -> MakeRemote:
    """Build a repository from one mapping of path to content per commit; gives the commit ids."""

    def make(repo: str, commits: Sequence[Mapping[str, Content]]) -> list[str]:
        directory = remotes / repo
        directory.mkdir(parents=True)
        fixture_git(directory, "init", "-q", "--bare", "--template=")
        fixture_git(directory, "config", "uploadpack.allowFilter", "true")
        fixture_git(directory, "config", "uploadpack.allowAnySHA1InWant", "true")
        ids: list[str] = []
        for number, files in enumerate(commits):
            index = b""
            for path, content in files.items():
                if content is None:
                    mode, oid = "0", _NO_OBJECT
                else:
                    mode, data = ("100644", content) if isinstance(content, bytes) else content
                    if mode == "160000":
                        oid = data.decode()
                    else:
                        out = fixture_git(directory, "hash-object", "-w", "--stdin", stdin=data)
                        oid = out.decode().strip()
                index += f"{mode} {oid}\t".encode() + path.encode("utf-8", "surrogateescape")
                index += b"\0"
            fixture_git(directory, "update-index", "-z", "--index-info", stdin=index)
            tree = fixture_git(directory, "write-tree").decode().strip()
            parents = ["-p", ids[-1]] if ids else []
            message = f"commit {number}\n".encode()
            commit = fixture_git(directory, "commit-tree", tree, *parents, stdin=message)
            ids.append(commit.decode().strip())
            fixture_git(directory, "update-ref", "refs/heads/main", ids[-1])
        return ids

    return make


@pytest.fixture
def git_client(tmp_path: Path, remotes: Path) -> GitClient:
    """A client that reads the fixture repositories; only a test can make one."""
    return GitClient(tmp_path / "git-home", file_remotes=remotes)


@pytest.fixture
def layout(tmp_path: Path) -> CacheLayout:
    return CacheLayout(tmp_path / "cache")
