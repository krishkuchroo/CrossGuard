"""Small fakes for the remaining ports, and the port set the skeleton runs on."""

from __future__ import annotations

from crossguard_pipeline import InMemoryAuditSink, PatchSandboxRequest, PatchSandboxResult, Ports

from .fake_github import FakeGitHub
from .fake_llm import FakeLLM


class FakePatchSandbox:
    """Returns one fixed result and records every request."""

    def __init__(self, result: PatchSandboxResult | None = None) -> None:
        self.result = result or PatchSandboxResult(
            patch_applied=False, default_branch_tests_passed=False
        )
        self.requests: list[PatchSandboxRequest] = []

    def run(self, request: PatchSandboxRequest) -> PatchSandboxResult:
        self.requests.append(request)
        return self.result


class RecordingAuditSink(InMemoryAuditSink):
    """The pipeline's in-memory sink under the name the tests use.

    ``events`` holds every finished event in the order emitted, and
    ``chain_is_intact()`` verifies the stored JSON of every chain.
    """


def skeleton_ports(
    *,
    llm: FakeLLM | None = None,
    github: FakeGitHub | None = None,
    sandbox: FakePatchSandbox | None = None,
    audit: RecordingAuditSink | None = None,
) -> Ports:
    """Ports backed entirely by fakes."""
    return Ports(
        llm=llm or FakeLLM(),
        github=github or FakeGitHub(),
        sandbox=sandbox or FakePatchSandbox(),
        audit=audit or RecordingAuditSink(),
    )
