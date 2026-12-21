"""The tracer: ``LauncherSandbox.run`` through the launcher app into an in-process runner."""

from __future__ import annotations

import hashlib
import io
import re
import sys
import tarfile
from pathlib import Path

import httpx

from crossguard_contracts import PatchProposal
from crossguard_pipeline.ports import PatchSandboxRequest
from crossguard_sandbox.client import LauncherSandbox
from crossguard_sandbox.config import RunLimits
from crossguard_sandbox.launcher import LauncherDeps, create_launcher_app
from crossguard_sandbox.runner import execute, result_line
from crossguard_sandbox.runtime import RunOutput
from crossguard_sandbox.testclient import asgi_transport

HEAD_CALC = "def add(a: int, b: int) -> int:\n    return a - b\n"
TEST_CALC = "from calc import add\n\n\ndef test_add() -> None:\n    assert add(2, 3) == 5\n"
PATCH = (
    "diff --git a/calc.py b/calc.py\n"
    "--- a/calc.py\n"
    "+++ b/calc.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def add(a: int, b: int) -> int:\n"
    "-    return a - b\n"
    "+    return a + b\n"
)
TOKEN = "t" * 32


class InProcessRuntime:
    """A ``ContainerRuntime`` that runs the runner in this process on an extracted context."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.networks: list[str] = []

    def build(self, context_tar: bytes, *, tag: str) -> str:
        with tarfile.open(fileobj=io.BytesIO(context_tar), mode="r:") as tar:
            tar.extractall(self.root / "context", filter="data")
        return "sha256:" + hashlib.sha256(context_tar).hexdigest()

    def run(self, image_id: str, *, stdin: bytes, network: str, limits: RunLimits) -> RunOutput:
        self.networks.append(network)
        work = self.root / "work"
        result = execute(
            stdin,
            src=str(self.root / "context" / "src"),
            default=str(self.root / "context" / "default"),
            work=str(work),
            command_timeout=60,
        )
        return RunOutput(0, (result_line(result) + "\n").encode(), False)


def test_a_patch_request_goes_through_the_launcher_and_the_runner(tmp_path: Path) -> None:
    head = tmp_path / "head"
    default = tmp_path / "default"
    (head / "tests").mkdir(parents=True)
    (default / "tests").mkdir(parents=True)
    (head / "calc.py").write_text(HEAD_CALC)
    (default / "calc.py").write_text(HEAD_CALC)
    (default / "tests" / "test_calc.py").write_text(TEST_CALC)
    runtime = InProcessRuntime(tmp_path / "rt")
    app = create_launcher_app(
        LauncherDeps(token=TOKEN.encode(), runtime=runtime, limits=RunLimits())
    )
    sandbox = LauncherSandbox(
        "http://launcher",
        TOKEN,
        http=httpx.Client(transport=asgi_transport(app)),
        test_command=[sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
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
    assert result.proof_failed_before is None
    assert result.proof_passed_after is None
    assert result.exit_code == 0
    assert result.log_ref is not None
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", result.log_ref)
    assert runtime.networks == ["none"]
