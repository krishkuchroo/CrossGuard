"""End to end through a real Docker daemon: launcher, build, run and the confinement flags.

Needs a running daemon, ``python:3.12-slim`` present locally (the run uses ``--pull=false``) and
network for the dependency install in the build. Skipped unless ``CROSSGUARD_TEST_DOCKER=1``.
Nothing here is run by the build-time checks.
"""

from __future__ import annotations

import os
from pathlib import Path

import httpx
import pytest

from crossguard_contracts import PatchProposal
from crossguard_pipeline.ports import PatchSandboxRequest
from crossguard_sandbox.client import LauncherSandbox
from crossguard_sandbox.config import RunLimits
from crossguard_sandbox.launcher import LauncherDeps, create_launcher_app
from crossguard_sandbox.runtime import DockerCliRuntime
from crossguard_sandbox.testclient import asgi_transport

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.environ.get("CROSSGUARD_TEST_DOCKER") != "1",
        reason="set CROSSGUARD_TEST_DOCKER=1 with a running Docker daemon to run this test",
    ),
]

TOKEN = "t" * 32
BUGGY = "def add(a: int, b: int) -> int:\n    return a - b\n"
CALC_TEST = "from calc import add\n\n\ndef test_add() -> None:\n    assert add(2, 3) == 5\n"
CONFINEMENT_TEST = """import os
import socket

import pytest


def test_runs_as_nobody() -> None:
    assert os.getuid() == 65534


def test_root_filesystem_is_read_only() -> None:
    assert os.statvfs("/").f_flag & os.ST_RDONLY


def test_there_is_no_network() -> None:
    with pytest.raises(OSError):
        socket.create_connection(("1.1.1.1", 53), timeout=3)
"""
PATCH = (
    "diff --git a/calc.py b/calc.py\n--- a/calc.py\n+++ b/calc.py\n@@ -1,2 +1,2 @@\n"
    " def add(a: int, b: int) -> int:\n-    return a - b\n+    return a + b\n"
)


def test_a_patch_runs_in_a_container_with_no_network(tmp_path: Path) -> None:
    head, default = tmp_path / "head", tmp_path / "default"
    (head / "tests").mkdir(parents=True)
    (default / "tests").mkdir(parents=True)
    (head / "calc.py").write_text(BUGGY)
    (default / "calc.py").write_text(BUGGY)
    (default / "requirements.txt").write_text("pytest\n")
    (head / "requirements.txt").write_text("pytest\n")
    (default / "tests" / "test_calc.py").write_text(CALC_TEST)
    (default / "tests" / "test_confinement.py").write_text(CONFINEMENT_TEST)
    runtime = DockerCliRuntime("docker", limits=RunLimits())
    app = create_launcher_app(
        LauncherDeps(token=TOKEN.encode(), runtime=runtime, limits=RunLimits())
    )
    sandbox = LauncherSandbox(
        "http://launcher",
        TOKEN,
        http=httpx.Client(transport=asgi_transport(app), timeout=900),
        test_command=["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"],
    )
    request = PatchSandboxRequest(
        head_dir=head,
        default_branch_dir=default,
        proposal=PatchProposal(target_finding_ids=["f-1"], unified_diff=PATCH),
        targets=(),
    )

    result = sandbox.run(request)

    assert result.patch_applied is True
    assert result.default_branch_tests_passed is True
