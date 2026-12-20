"""Small fakes for the remaining ports, and the port set the skeleton runs on."""

from __future__ import annotations

from crossguard_contracts import AuditEvent
from crossguard_pipeline import PatchSandboxRequest, PatchSandboxResult, Ports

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


class RecordingAuditSink:
    """Keeps events in memory, in the order they were emitted."""

    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def emit(self, event: AuditEvent) -> None:
        self.events.append(event)

    def chain_is_intact(self) -> bool:
        """Each event's hash is right and links to the one before it."""
        previous: str | None = None
        for seq, event in enumerate(self.events):
            if event.seq != seq or event.prev_hash != previous or not event.hash_is_valid():
                return False
            previous = event.hash
        return True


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
