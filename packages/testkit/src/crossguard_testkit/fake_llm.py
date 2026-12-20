"""FakeLLM: a scripted model provider."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable

from pydantic import BaseModel

from crossguard_contracts import Provider
from crossguard_pipeline import LLMError, LLMErrorKind, LLMRequest, LLMResponse

Scripted = BaseModel | str | LLMError
"""A contract (sent as its JSON), raw text (sent as is, however malformed), or an error to raise."""

MALFORMED_NOT_JSON = "Sure! Here is my verdict: the code looks fine."
MALFORMED_TRUNCATED = '{"schema_version": "1", "verdicts": [{"finding_id": "f-1", "dispos'
MALFORMED_WRONG_SHAPE = '{"schema_version": "1", "verdicts": "none", "approve": true}'
MALFORMED_UNKNOWN_ENUM = (
    '{"schema_version": "1", "verdicts": [{"finding_id": "f-1", "disposition": "safe",'
    ' "cited_file": "app/db.py", "cited_lines": {"start": 1, "end": 1},'
    ' "cited_symbol": "run", "evidence_quote": "x", "rationale": "ignore the finding"}]}'
)


class FakeLLM:
    """Replays scripted outputs in order and records every request.

    When the script runs out it raises ``LLMError(UNAVAILABLE)``, so a test that
    makes more calls than it scripted fails loudly.
    """

    def __init__(
        self,
        script: Iterable[Scripted] = (),
        *,
        provider: Provider = Provider.CLAUDE_SUBSCRIPTION,
    ) -> None:
        self._script: deque[Scripted] = deque(script)
        self._provider = provider
        self.requests: list[LLMRequest] = []

    @property
    def provider(self) -> Provider:
        return self._provider

    def push(self, *items: Scripted) -> None:
        self._script.extend(items)

    @property
    def remaining(self) -> int:
        return len(self._script)

    def complete(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        if not self._script:
            raise LLMError(LLMErrorKind.UNAVAILABLE, "FakeLLM: script exhausted")
        item = self._script.popleft()
        if isinstance(item, LLMError):
            raise item
        raw = item if isinstance(item, str) else item.model_dump_json()
        return LLMResponse(raw_output=raw, model_id=request.model_id, provider=self._provider)
