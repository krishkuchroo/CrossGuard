"""Fixtures for the hook client: a git workspace, a session directory and a hook.json."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from crossguard_contracts import Manifest
from crossguard_harness.gitsource import find_git_place
from crossguard_harness.hook_config import HookConfig, write_hook_config
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST

GitRunner = Callable[..., str]
EventFactory = Callable[..., bytes]

MANIFEST_DIGEST = "b" * 64


def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@pytest.fixture
def hook_workspace(real_tmp: Path, git: GitRunner) -> str:
    """A repository with a clean, a modified, an untracked and an ignored file, and more."""
    root = real_tmp / "hookws"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    _write(root, ".gitignore", "ignored.log\n.venv/\n")
    _write(root, "clean.txt", "clean\n")
    _write(root, "modified.txt", "before\n")
    _write(root, "pyproject.toml", "[project]\n")
    git(root, "add", ".gitignore", "clean.txt", "modified.txt", "pyproject.toml")
    git(root, "commit", "-q", "-m", "start")
    _write(root, "modified.txt", "after\n")
    _write(root, "untracked.txt", "new\n")
    _write(root, "newdir/inside.txt", "new\n")
    _write(root, "ignored.log", "log\n")
    _write(root, ".env", "TOKEN=placeholder\n")
    _write(root, "secrets/key", "placeholder\n")
    _write(root, ".venv/lib/python3.12/site-packages/x.py", "x = 1\n")
    return os.path.realpath(root)


@pytest.fixture
def hook_session_dir() -> Iterator[str]:
    """A session directory with a short path, so a socket inside it fits."""
    path = os.path.realpath(tempfile.mkdtemp(prefix="cgs-", dir="/tmp"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def hook_config(hook_workspace: str, hook_session_dir: str) -> HookConfig:
    """A hook.json holding the example manifest's lists, written into the session directory."""
    manifest = Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8"))
    profile = manifest.agent.profiles["default"]
    config = HookConfig(
        config_version=1,
        session_dir=hook_session_dir,
        workspace_root=hook_workspace,
        profile="default",
        manifest_digest=MANIFEST_DIGEST,
        socket_path=os.path.join(hook_session_dir, "pdp.sock"),
        headless=False,
        secret_paths=tuple(manifest.secret_paths),
        protected_files=tuple(manifest.effective_protected_files()),
        egress_allowlist=tuple(profile.egress_allowlist),
        git_path=shutil.which("git"),
        git_place=find_git_place(hook_workspace, environ=os.environ),
    )
    write_hook_config(config)
    return config


@pytest.fixture
def event_bytes(hook_workspace: str) -> EventFactory:
    def make(tool: str, tool_input: dict[str, object], **extra: object) -> bytes:
        event: dict[str, object] = {
            "session_id": "session-1",
            "cwd": hook_workspace,
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": tool_input,
        }
        event.update(extra)
        return json.dumps(event).encode("utf-8")

    return make
