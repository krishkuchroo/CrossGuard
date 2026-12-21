"""The model and sandbox ports for the in-process driver, and what they default to.

An unconfigured service fails closed: the default model provider always raises
``LLMError(UNAVAILABLE)`` and the default sandbox applies nothing and passes nothing. A real
provider (lane V) and the patch sandbox client (phase 4) plug in through ``PortsFactory``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from crossguard_contracts import Provider
from crossguard_pipeline import (
    LLMError,
    LLMErrorKind,
    LLMProvider,
    LLMRequest,
    LLMResponse,
    PatchSandboxPort,
    PatchSandboxRequest,
    PatchSandboxResult,
)


class UnavailableLLM:
    """A model provider that never answers."""

    @property
    def provider(self) -> Provider:
        return Provider.CLAUDE_SUBSCRIPTION

    def complete(self, request: LLMRequest) -> LLMResponse:
        del request
        raise LLMError(LLMErrorKind.UNAVAILABLE, "no model provider is configured")


class UnavailableSandbox:
    """A patch sandbox that applies nothing, so no patch is ever accepted."""

    def run(self, request: PatchSandboxRequest) -> PatchSandboxResult:
        del request
        return PatchSandboxResult(patch_applied=False, default_branch_tests_passed=False)


@dataclass(frozen=True)
class PortsFactory:
    """Builds the model and sandbox ports for one attempt."""

    llm: Callable[[], LLMProvider] = UnavailableLLM
    sandbox: Callable[[], PatchSandboxPort] = UnavailableSandbox
