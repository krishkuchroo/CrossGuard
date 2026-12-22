"""Waiting, trying again and falling back, with a fake clock and scripted providers.

No test sleeps: the sleep is a function that records its argument and moves
the fake clock.
"""

from __future__ import annotations

import inspect
from collections.abc import Sequence
from dataclasses import replace
from typing import Any

import pytest

from crossguard_contracts import Provider, Verdict
from crossguard_pipeline.ports import LLMError, LLMErrorKind, LLMRequest, LLMResponse
from crossguard_pipeline.providers import errors, recovery
from crossguard_pipeline.providers.recovery import (
    BACKOFF_SECONDS,
    MAX_ATTEMPTS,
    complete_with_recovery,
)
from crossguard_testkit import FakeLLM

MARKER = "quokka-in-a-provider-error"
ANSWER = Verdict()
START = 1000.0

USAGE = LLMErrorKind.USAGE_LIMIT
RATE = LLMErrorKind.RATE_LIMIT
TIMEOUT = LLMErrorKind.TIMEOUT
UNAVAILABLE = LLMErrorKind.UNAVAILABLE

REQUEST = LLMRequest(
    purpose="verdict",
    system_prompt="system prompt of the test",
    input_text="input of the test",
    json_schema={},
    model_id="model-of-the-request",
    seed=3,
)


class Clock:
    """A clock that only the recorded sleep moves."""

    def __init__(self, *, moves: bool = True) -> None:
        self.now = START
        self.sleeps: list[float] = []
        self._moves = moves

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        if self._moves:
            self.now += seconds


def _err(kind: LLMErrorKind) -> LLMError:
    return LLMError(kind, f"text of a provider {MARKER}")


def _run(
    primary: FakeLLM,
    clock: Clock,
    *,
    budget: float = 900.0,
    call_timeout_s: float = 180.0,
    fallback: FakeLLM | None = None,
    backoff: Sequence[float] | None = None,
) -> LLMResponse:
    return complete_with_recovery(
        primary,
        REQUEST,
        deadline=START + budget,
        clock=clock,
        sleep=clock.sleep,
        call_timeout_s=call_timeout_s,
        fallback=fallback,
        backoff=backoff,
    )


def _assert_built_here(error: LLMError) -> None:
    assert str(error) in errors.TEXTS.values()
    assert MARKER not in repr(error) and MARKER not in repr(error.args)
    assert error.__cause__ is None
    assert error.__context__ is None


# --- answers and waiting ------------------------------------------------------------------------


def test_answer_at_once_makes_one_call_and_no_sleep() -> None:
    primary, clock = FakeLLM([ANSWER]), Clock()

    response = _run(primary, clock)

    assert response.raw_output == ANSWER.model_dump_json()
    assert len(primary.requests) == 1
    assert clock.sleeps == []


def test_rate_limit_then_answer_sleeps_the_first_value_once() -> None:
    primary, clock = FakeLLM([_err(RATE), ANSWER]), Clock()

    response = _run(primary, clock)

    assert response.raw_output == ANSWER.model_dump_json()
    assert clock.sleeps == [BACKOFF_SECONDS[0]]
    assert len(primary.requests) == 2


def test_three_waited_kinds_sleep_the_first_three_values_in_order() -> None:
    primary, clock = FakeLLM([_err(USAGE), _err(TIMEOUT), _err(RATE), ANSWER]), Clock()

    _run(primary, clock)

    assert clock.sleeps == list(BACKOFF_SECONDS[:3])
    assert BACKOFF_SECONDS == (5.0, 15.0, 30.0, 60.0, 120.0)


def test_after_the_last_value_every_further_wait_has_that_value() -> None:
    primary, clock = FakeLLM([*[_err(RATE)] * 7, ANSWER]), Clock()

    _run(primary, clock, budget=10_000.0)

    assert clock.sleeps == [*BACKOFF_SECONDS, BACKOFF_SECONDS[-1], BACKOFF_SECONDS[-1]]


def test_backoff_argument_replaces_the_schedule() -> None:
    primary, clock = FakeLLM([_err(RATE), _err(USAGE), _err(RATE), ANSWER]), Clock()

    _run(primary, clock, backoff=[1.0, 2.0])

    assert clock.sleeps == [1.0, 2.0, 2.0]


@pytest.mark.parametrize("kind", [USAGE, RATE, TIMEOUT])
def test_empty_backoff_raises_the_first_waited_kind_again_at_once(kind: LLMErrorKind) -> None:
    primary, clock = FakeLLM([_err(kind), ANSWER]), Clock()

    with pytest.raises(LLMError) as caught:
        _run(primary, clock, backoff=())

    assert caught.value.kind is kind
    assert len(primary.requests) == 1
    assert clock.sleeps == []
    _assert_built_here(caught.value)


# --- the deadline -------------------------------------------------------------------------------


@pytest.mark.parametrize("budget", [BACKOFF_SECONDS[0], BACKOFF_SECONDS[0] - 1.0])
def test_wait_that_would_end_at_or_after_the_deadline_is_not_started(budget: float) -> None:
    primary, clock = FakeLLM([_err(USAGE), ANSWER]), Clock()

    with pytest.raises(LLMError) as caught:
        _run(primary, clock, budget=budget)

    assert caught.value.kind is USAGE
    assert clock.sleeps == []
    assert len(primary.requests) == 1
    _assert_built_here(caught.value)


def test_wait_that_ends_before_the_deadline_is_made() -> None:
    primary, clock = FakeLLM([_err(USAGE), ANSWER]), Clock()

    _run(primary, clock, budget=BACKOFF_SECONDS[0] + 0.5)

    assert clock.sleeps == [BACKOFF_SECONDS[0]]


def test_later_wait_that_does_not_fit_ends_the_waiting_with_the_last_kind() -> None:
    primary, clock = FakeLLM([_err(RATE), _err(TIMEOUT), ANSWER]), Clock()

    with pytest.raises(LLMError) as caught:
        _run(primary, clock, budget=BACKOFF_SECONDS[0] + BACKOFF_SECONDS[1])

    assert caught.value.kind is TIMEOUT
    assert clock.sleeps == [BACKOFF_SECONDS[0]]
    assert len(primary.requests) == 2


@pytest.mark.parametrize("budget", [0.0, -5.0, float("nan")])
def test_deadline_that_has_passed_makes_no_call_and_is_a_timeout(budget: float) -> None:
    primary, clock = FakeLLM([ANSWER]), Clock()
    fallback = FakeLLM([ANSWER], provider=Provider.OLLAMA)

    with pytest.raises(LLMError) as caught:
        _run(primary, clock, budget=budget, fallback=fallback)

    assert caught.value.kind is TIMEOUT
    assert primary.requests == [] and fallback.requests == []
    assert clock.sleeps == []
    _assert_built_here(caught.value)


def test_every_request_has_the_smaller_of_call_timeout_and_time_left() -> None:
    primary, clock = FakeLLM([_err(RATE), _err(RATE), _err(RATE), ANSWER]), Clock()

    _run(primary, clock, budget=200.0, call_timeout_s=180.0)

    assert [request.timeout_s for request in primary.requests] == [180.0, 180.0, 180.0, 150.0]
    assert all(
        request.timeout_s is not None and request.timeout_s <= 180.0 for request in primary.requests
    )
    assert [replace(request, timeout_s=None) for request in primary.requests] == [REQUEST] * 4


def test_short_call_timeout_is_used_when_it_is_the_smaller_one() -> None:
    primary, clock = FakeLLM([ANSWER]), Clock()

    _run(primary, clock, budget=900.0, call_timeout_s=30.0)

    assert primary.requests[0].timeout_s == 30.0


def test_clock_that_never_moves_ends_after_max_attempts_as_unavailable() -> None:
    primary, clock = FakeLLM([_err(RATE)] * (MAX_ATTEMPTS + 10)), Clock(moves=False)

    with pytest.raises(LLMError) as caught:
        _run(primary, clock)

    assert caught.value.kind is UNAVAILABLE
    assert len(primary.requests) == MAX_ATTEMPTS == 64
    assert len(clock.sleeps) == MAX_ATTEMPTS
    _assert_built_here(caught.value)


# --- the fallback -------------------------------------------------------------------------------


def test_unavailable_without_a_fallback_is_raised_at_once_and_asks_no_one_else() -> None:
    primary, clock = FakeLLM([_err(UNAVAILABLE), ANSWER]), Clock()
    not_passed = FakeLLM([ANSWER], provider=Provider.OLLAMA)

    with pytest.raises(LLMError) as caught:
        _run(primary, clock)

    assert caught.value.kind is UNAVAILABLE
    assert len(primary.requests) == 1
    assert not_passed.requests == []
    assert clock.sleeps == []
    _assert_built_here(caught.value)


def test_unavailable_with_a_fallback_calls_it_at_once() -> None:
    primary, clock = FakeLLM([_err(UNAVAILABLE), ANSWER]), Clock()
    fallback = FakeLLM([ANSWER], provider=Provider.OLLAMA)

    response = _run(primary, clock, fallback=fallback)

    assert clock.sleeps == []
    assert len(primary.requests) == 1
    (sent,) = fallback.requests
    assert sent.model_id == ""
    assert replace(sent, model_id=REQUEST.model_id, timeout_s=None) == REQUEST
    assert sent.timeout_s == 180.0
    assert response.provider is Provider.OLLAMA
    assert response.raw_output == ANSWER.model_dump_json()


def test_answer_of_the_fallback_is_returned_as_the_fallback_gave_it() -> None:
    given = LLMResponse(
        raw_output=ANSWER.model_dump_json(),
        model_id="model-of-the-fallback",
        provider=Provider.OLLAMA,
        input_tokens=11,
        output_tokens=5,
    )

    class Fixed:
        @property
        def provider(self) -> Provider:
            return Provider.OLLAMA

        def complete(self, request: LLMRequest) -> LLMResponse:
            return given

    clock = Clock()

    response = complete_with_recovery(
        FakeLLM([_err(UNAVAILABLE)]),
        REQUEST,
        deadline=START + 900.0,
        clock=clock,
        sleep=clock.sleep,
        call_timeout_s=180.0,
        fallback=Fixed(),
    )

    assert response is given


def test_fallback_is_never_called_while_the_primary_only_raises_waited_kinds() -> None:
    primary, clock = FakeLLM([_err(RATE), _err(USAGE), _err(TIMEOUT), ANSWER]), Clock()
    fallback = FakeLLM([ANSWER], provider=Provider.OLLAMA)

    _run(primary, clock, fallback=fallback)

    assert fallback.requests == []
    assert len(primary.requests) == 4


def test_fallback_is_not_called_when_the_waiting_on_the_primary_ends() -> None:
    primary, clock = FakeLLM([_err(USAGE)] * 3), Clock()
    fallback = FakeLLM([ANSWER], provider=Provider.OLLAMA)

    with pytest.raises(LLMError) as caught:
        _run(primary, clock, fallback=fallback, backoff=())

    assert caught.value.kind is USAGE
    assert fallback.requests == []


def test_primary_is_never_called_again_after_the_fallback_took_over() -> None:
    primary = FakeLLM([_err(RATE), _err(UNAVAILABLE), ANSWER, ANSWER])
    fallback = FakeLLM([_err(RATE), _err(TIMEOUT), ANSWER], provider=Provider.OLLAMA)
    clock = Clock()

    response = _run(primary, clock, fallback=fallback)

    assert response.provider is Provider.OLLAMA
    assert len(primary.requests) == 2
    assert len(fallback.requests) == 3
    assert primary.remaining == 2


def test_fallback_waits_the_same_way_with_the_schedule_started_again() -> None:
    primary = FakeLLM([_err(RATE), _err(RATE), _err(UNAVAILABLE)])
    fallback = FakeLLM([_err(USAGE), _err(TIMEOUT), ANSWER], provider=Provider.OLLAMA)
    clock = Clock()

    _run(primary, clock, fallback=fallback)

    assert clock.sleeps == [*BACKOFF_SECONDS[:2], *BACKOFF_SECONDS[:2]]
    assert [request.timeout_s for request in fallback.requests] == [180.0, 180.0, 180.0]


def test_unavailable_on_the_fallback_is_raised_as_unavailable() -> None:
    primary = FakeLLM([_err(UNAVAILABLE), ANSWER])
    fallback = FakeLLM([_err(RATE), _err(UNAVAILABLE), ANSWER], provider=Provider.OLLAMA)
    clock = Clock()

    with pytest.raises(LLMError) as caught:
        _run(primary, clock, fallback=fallback)

    assert caught.value.kind is UNAVAILABLE
    assert len(primary.requests) == 1
    assert len(fallback.requests) == 2
    _assert_built_here(caught.value)


def test_waiting_on_the_fallback_ends_with_the_kind_of_its_last_error() -> None:
    primary = FakeLLM([_err(UNAVAILABLE)])
    fallback = FakeLLM([_err(USAGE), ANSWER], provider=Provider.OLLAMA)
    clock = Clock()

    with pytest.raises(LLMError) as caught:
        _run(primary, clock, fallback=fallback, backoff=())

    assert caught.value.kind is USAGE
    _assert_built_here(caught.value)


def test_fallback_gets_its_own_attempt_count_with_a_clock_that_never_moves() -> None:
    primary = FakeLLM([*[_err(RATE)] * 5, _err(UNAVAILABLE)])
    fallback = FakeLLM([_err(RATE)] * (MAX_ATTEMPTS + 5), provider=Provider.OLLAMA)
    clock = Clock(moves=False)

    with pytest.raises(LLMError) as caught:
        _run(primary, clock, fallback=fallback)

    assert caught.value.kind is UNAVAILABLE
    assert len(primary.requests) == 6
    assert len(fallback.requests) == MAX_ATTEMPTS


# --- what is raised -----------------------------------------------------------------------------


def test_exception_that_is_no_llm_error_reaches_the_caller_unchanged() -> None:
    class Odd(Exception):
        pass

    raised = Odd("unchanged")

    class Broken:
        @property
        def provider(self) -> Provider:
            return Provider.CLAUDE_SUBSCRIPTION

        def complete(self, request: LLMRequest) -> LLMResponse:
            raise raised

    clock = Clock()

    with pytest.raises(Odd) as caught:
        complete_with_recovery(
            Broken(),
            REQUEST,
            deadline=START + 900.0,
            clock=clock,
            sleep=clock.sleep,
            call_timeout_s=180.0,
            fallback=FakeLLM([ANSWER]),
        )

    assert caught.value is raised
    assert clock.sleeps == []


def test_every_error_raised_is_built_here_and_not_the_providers_own() -> None:
    scripts: list[tuple[list[Any], dict[str, Any]]] = [
        ([_err(UNAVAILABLE)], {}),
        ([_err(RATE)], {"backoff": ()}),
        ([_err(USAGE)], {"budget": 1.0}),
        ([_err(TIMEOUT)], {"backoff": ()}),
        ([ANSWER], {"budget": 0.0}),
    ]

    for script, arguments in scripts:
        provider_error = script[0]
        with pytest.raises(LLMError) as caught:
            _run(FakeLLM(script), Clock(), **arguments)
        assert caught.value is not provider_error
        _assert_built_here(caught.value)


def test_signature_is_the_one_other_plans_rely_on() -> None:
    parameters = inspect.signature(complete_with_recovery).parameters

    assert list(parameters) == [
        "primary",
        "request",
        "deadline",
        "clock",
        "sleep",
        "call_timeout_s",
        "fallback",
        "backoff",
    ]
    assert parameters["fallback"].default is None
    assert parameters["backoff"].default is None
    assert all(
        parameters[name].kind is inspect.Parameter.KEYWORD_ONLY for name in list(parameters)[2:]
    )
    assert {USAGE, RATE, TIMEOUT} == recovery.WAITED
