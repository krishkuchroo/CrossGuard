"""A span and metrics around each model call: which model, how long, how much, how it ended.

The prompt, the answer and the text of an error are never read here. No model provider exists in
this repository yet, so this has been used with stand-ins only. The ports do not deliver a
response id or a finish reason, so neither is exported.
"""

from __future__ import annotations

import time
from typing import Final

from crossguard_contracts import Provider
from crossguard_pipeline import LLMError, LLMProvider, LLMRequest, LLMResponse

from . import names
from .telemetry import ReviewIds, SpanHandle, Telemetry

_PROVIDER_NAMES: Final[dict[str, str]] = {
    Provider.CLAUDE_SUBSCRIPTION.value: "anthropic",
    Provider.ANTHROPIC_API.value: "anthropic",
    Provider.OLLAMA.value: "ollama",
}


class TracedProvider:
    """An ``LLMProvider`` that passes on the answer or the exception of ``inner`` unchanged.

    The span hangs under the current one, or under the root of ``ids`` when a stage calls this
    from a thread of its own.
    """

    def __init__(
        self, inner: LLMProvider, telemetry: Telemetry, ids: ReviewIds | None = None
    ) -> None:
        self._inner = inner
        self._telemetry = telemetry
        self._ids = ids

    @property
    def provider(self) -> Provider:
        return self._inner.provider

    def complete(self, request: LLMRequest) -> LLMResponse:
        telemetry = self._telemetry
        word = telemetry.guarded(lambda: self._inner.provider.value, names.OTHER)
        labels: dict[str, object] = {
            "gen_ai.operation.name": "chat",
            "gen_ai.provider.name": _PROVIDER_NAMES.get(word, names.OTHER),
            "gen_ai.request.model": request.model_id,
        }
        begun = time.monotonic()
        outcome = "failed"
        try:
            with telemetry.child(self._ids, f"{names.CHAT_PREFIX}{request.model_id}") as span:
                telemetry.annotate(
                    {
                        **labels,
                        "crossguard.llm.provider": word,
                        "crossguard.llm.purpose": request.purpose,
                    }
                )
                try:
                    response = self._inner.complete(request)
                    outcome = "completed"
                except LLMError as exc:
                    outcome = str(exc.kind)
                    raise
                finally:
                    span.set("crossguard.llm.outcome", outcome)
                telemetry.guarded(lambda: self._answered(span, request, response, labels), None)
                return response
        finally:
            telemetry.record(
                names.OPERATION_DURATION,
                time.monotonic() - begun,
                {**labels, "crossguard.llm.outcome": outcome},
            )

    def _answered(
        self,
        span: SpanHandle,
        request: LLMRequest,
        response: LLMResponse,
        labels: dict[str, object],
    ) -> None:
        span.set("gen_ai.response.model", response.model_id)
        for kind, tokens in (("input", response.input_tokens), ("output", response.output_tokens)):
            if tokens > 0:  # a provider that does not report them leaves 0
                span.set(f"gen_ai.usage.{kind}_tokens", tokens)
                self._telemetry.record(
                    names.TOKEN_USAGE, tokens, {**labels, "gen_ai.token.type": kind}
                )
        cost = response.cost_usd_estimate
        if cost is not None:
            span.set("harness.cost.usd", cost)
            self._telemetry.add(
                names.COST,
                cost,
                {
                    "gen_ai.provider.name": labels["gen_ai.provider.name"],
                    "gen_ai.request.model": request.model_id,
                    "crossguard.llm.purpose": request.purpose,
                },
            )
