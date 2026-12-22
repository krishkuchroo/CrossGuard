"""The model port of an evaluation run: one provider, one model, every call accounted for.

The pipeline may catch any error of its model step and go on. What it returns then looks like a
review, but a part of the answers is missing. So this port remembers what went wrong and says it
after the review, whatever the pipeline did with the error.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from math import inf
from time import monotonic
from typing import Final

from crossguard_contracts import Provider
from crossguard_pipeline.ports import (
    LLMError,
    LLMErrorKind,
    LLMProvider,
    LLMRequest,
    LLMResponse,
)

from .errors import EvalError
from .records import RecordRefused
from .system import ModelIdentity, SystemPaused
from .untrusted import shown


class UnansweredCall(EvalError):
    """A call of the model step got no answer. The case failed and can be tried again."""


@dataclass(frozen=True)
class PurposeTotals:
    """What the calls of one purpose used since ``start``.

    ``calls`` and ``seconds`` include the calls that failed, because they use up the budget too.
    Tokens and cost are those of the answers; ``None`` means that at least one did not state them.
    """

    purpose: str
    calls: int
    input_tokens: int | None
    output_tokens: int | None
    api_equivalent_usd: float | None
    seconds: float


# The seed is a part of it: the same question with another seed is a stability run and no retry.
type _Question = tuple[str, str, int | None]


@dataclass(frozen=True)
class _Call:
    purpose: str
    seconds: float
    answer: LLMResponse | None


@dataclass(frozen=True)
class _Unanswered:
    pauses: bool
    text: str


def _tokens(stated: int) -> int | None:
    """The port has no other way to leave a count out than 0."""
    return stated if stated > 0 else None


def _cost(stated: float | None) -> float | None:
    """A cost that is no amount, such as NaN, would spoil every sum it is part of."""
    return stated if stated is not None and 0 <= stated < inf else None


def _sum[N: (int, float)](values: Sequence[N | None]) -> N | None:
    """The sum, or ``None`` when a value is missing: a smaller sum would look like a true one."""
    stated = [value for value in values if value is not None]
    if not stated or len(stated) < len(values):
        return None
    return sum(stated[1:], stated[0])


class OneModel:
    """Passes calls on to one provider and lets no missing or foreign answer pass unnoticed.

    Call ``start`` before a review and ``settle`` after it, also when the review raised: an error
    of the provider that left the pipeline says less than ``settle`` does.
    """

    def __init__(
        self, inner: LLMProvider, identity: ModelIdentity, *, purposes: frozenset[str]
    ) -> None:
        if inner.provider != identity.provider:
            raise RecordRefused(
                f"the provider is {shown(inner.provider)}, not {identity.provider.value}"
            )
        self._inner: Final = inner
        self._identity: Final = identity
        self._purposes: Final = purposes
        self.start()

    @property
    def provider(self) -> Provider:
        return self._identity.provider

    def start(self) -> None:
        """Forget the review before."""
        self._calls: list[_Call] = []
        self._unanswered: dict[_Question, _Unanswered] = {}
        self._ending: EvalError | None = None

    def complete(self, request: LLMRequest) -> LLMResponse:
        """The answer of the one model.

        Raises ``LLMError`` where a retry of the pipeline can help. Raises ``SystemPaused`` or
        ``RecordRefused`` where nothing can save the review; every later call then ends the same
        way without asking the provider, because its answer would be thrown away.
        """
        if request.purpose not in self._purposes:
            raise LLMError(LLMErrorKind.UNAVAILABLE, "the evaluation does not ask for this purpose")
        self._check("the pipeline asked for the model", request.model_id, self._identity.model_id)
        answer = self._ask(request)
        self._check("an answer names the provider", answer.provider, self._identity.provider)
        self._check("an answer names the model", answer.model_id, self._identity.model_id)
        return answer

    def settle(self) -> None:
        """Raise what the review must end in, if a call was refused or stayed without an answer."""
        if self._ending is not None:
            raise self._ending
        unanswered = list(self._unanswered.values())
        pausing = [each for each in unanswered if each.pauses]
        if pausing:
            raise SystemPaused(f"the model cannot be reached: {pausing[0].text}")
        if unanswered:
            raise UnansweredCall(
                f"calls without an answer: {len(unanswered)}, the first: {unanswered[0].text}"
            )

    def totals(self) -> tuple[PurposeTotals, ...]:
        """What was used since ``start``, one entry per purpose that was asked for."""
        purposes = dict.fromkeys(call.purpose for call in self._calls)
        return tuple(self._totals_of(purpose) for purpose in purposes)

    def _totals_of(self, purpose: str) -> PurposeTotals:
        calls = [call for call in self._calls if call.purpose == purpose]
        answers = [call.answer for call in calls if call.answer is not None]
        return PurposeTotals(
            purpose=purpose,
            calls=len(calls),
            input_tokens=_sum([_tokens(answer.input_tokens) for answer in answers]),
            output_tokens=_sum([_tokens(answer.output_tokens) for answer in answers]),
            api_equivalent_usd=_sum([_cost(answer.cost_usd_estimate) for answer in answers]),
            seconds=sum(call.seconds for call in calls),
        )

    def _check(self, what: str, named: str, declared: str) -> None:
        """Raise the ending of the review: the one it has, or a refusal of this name."""
        if self._ending is None and named != declared:
            self._ending = RecordRefused(f"{what} {shown(named)}, not {shown(declared)}")
        if self._ending is not None:
            raise self._ending

    def _ask(self, request: LLMRequest) -> LLMResponse:
        """Ask the provider and note how it went."""
        question = (request.purpose, request.input_text, request.seed)
        answer: LLMResponse | None = None
        said = ""
        started = monotonic()
        try:
            answer = self._inner.complete(request)
        except LLMError as error:
            said = shown(str(error))
            if error.kind is not LLMErrorKind.USAGE_LIMIT:
                pauses = error.kind is LLMErrorKind.UNAVAILABLE
                self._unanswered[question] = _Unanswered(pauses, f"{error.kind.value} ({said})")
                raise
        except Exception as error:
            # Not an error the port knows, and still a call without an answer.
            self._unanswered[question] = _Unanswered(False, shown(type(error).__name__))
            raise
        finally:
            self._calls.append(_Call(request.purpose, monotonic() - started, answer))
        # Raised outside the handler: a chained error would carry the text of the provider along.
        if answer is None:
            self._ending = SystemPaused(f"the usage limit of the model is reached ({said})")
            raise self._ending
        self._unanswered.pop(question, None)
        return answer
