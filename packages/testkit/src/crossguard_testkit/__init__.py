"""CrossGuard shared fakes and fixtures. Lanes build against these."""

from .fake_github import FakeGitHub, RecordedCheckRun
from .fake_llm import (
    MALFORMED_NOT_JSON,
    MALFORMED_TRUNCATED,
    MALFORMED_UNKNOWN_ENUM,
    MALFORMED_WRONG_SHAPE,
    FakeLLM,
)
from .fake_pdp import FakePDP, PDPUnavailable, deny_tool, make_decision, prompt_when_tainted
from .fakes import FakePatchSandbox, RecordingAuditSink, skeleton_ports

__all__ = [
    "MALFORMED_NOT_JSON",
    "MALFORMED_TRUNCATED",
    "MALFORMED_UNKNOWN_ENUM",
    "MALFORMED_WRONG_SHAPE",
    "FakeGitHub",
    "FakeLLM",
    "FakePDP",
    "FakePatchSandbox",
    "PDPUnavailable",
    "RecordedCheckRun",
    "RecordingAuditSink",
    "deny_tool",
    "make_decision",
    "prompt_when_tainted",
    "skeleton_ports",
]
