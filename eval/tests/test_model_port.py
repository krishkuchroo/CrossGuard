"""The model port of a run, with scripted providers and a pipeline that swallows every error."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import suppress
from typing import Any, Literal

import pytest

from crossguard_contracts import Provider, RunRecord
from crossguard_eval import model_port
from crossguard_eval.errors import EvalError
from crossguard_eval.model_port import OneModel, PurposeTotals, UnansweredCall
from crossguard_eval.records import RecordRefused
from crossguard_eval.store import OutcomeKind, StoredRun
from crossguard_eval.system import ModelIdentity, PullRequestMaterial, Review, SystemPaused
from crossguard_pipeline.ports import LLMError, LLMErrorKind, LLMProvider, LLMRequest, LLMResponse

type MakeRecord = Callable[..., RunRecord]
type RunScript = Callable[..., StoredRun]
type Step = LLMResponse | Exception

MODEL = "example-model-1"
IDENTITY = ModelIdentity(provider=Provider.OLLAMA, model_id=MODEL, prompt_version="verifier-0")
LIMIT = LLMErrorKind.USAGE_LIMIT
RATE = LLMErrorKind.RATE_LIMIT
TIMEOUT = LLMErrorKind.TIMEOUT
UNAVAILABLE = LLMErrorKind.UNAVAILABLE


def ask(
    text: str = "one",
    *,
    purpose: Literal["verdict", "patch", "proof"] = "verdict",
    model_id: str = MODEL,
    seed: int | None = None,
) -> LLMRequest:
    return LLMRequest(purpose, "system", text, {}, model_id, seed)


def answer(**parts: Any) -> LLMResponse:
    values: dict[str, Any] = {"raw_output": "{}", "model_id": MODEL, "provider": Provider.OLLAMA}
    return LLMResponse(**(values | parts))


class Scripted:
    """Gives one step per call and fails the test when it is asked more often."""

    provider = Provider.OLLAMA

    def __init__(self, *steps: Step) -> None:
        self.steps = list(steps)

    def complete(self, request: LLMRequest) -> LLMResponse:
        step = self.steps.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


def one_model(*steps: Step, purposes: frozenset[str] = frozenset({"verdict"})) -> OneModel:
    return OneModel(Scripted(*steps), IDENTITY, purposes=purposes)


def swallow(port: LLMProvider, *requests: LLMRequest) -> None:
    """What a pipeline does that catches every ``Exception`` and goes on."""
    for request in requests:
        with suppress(Exception):
            port.complete(request)


def test_an_answer_of_the_model_is_passed_on_as_it_is() -> None:
    given = answer(raw_output="text")
    port = one_model(given)
    assert port.provider is Provider.OLLAMA
    assert port.complete(ask()) is given
    port.settle()


def test_a_provider_of_another_name_is_refused_before_any_call() -> None:
    other = IDENTITY.model_copy(update={"provider": Provider.ANTHROPIC_API})
    with pytest.raises(RecordRefused, match="provider is ollama, not anthropic_api"):
        OneModel(Scripted(), other, purposes=frozenset({"verdict"}))


def test_a_request_for_another_model_is_refused_without_a_call() -> None:
    port = one_model()
    message = "^the pipeline asked for the model other-2, not example-model-1$"
    with pytest.raises(RecordRefused, match=message):
        port.complete(ask(model_id="other-2"))
    with pytest.raises(RecordRefused, match=message):
        port.settle()
    assert port.totals() == ()


@pytest.mark.parametrize(
    ("foreign", "message"),
    [
        ({"model_id": "other-2"}, "names the model other-2, not example-model-1$"),
        ({"provider": Provider.ANTHROPIC_API}, "names the provider anthropic_api, not ollama$"),
        ({"model_id": "a\n\x1b[2J"}, r"names the model a\\n\\x1b\[2J, not example-model-1$"),
    ],
)
def test_a_foreign_answer_is_refused_also_after_a_good_one(
    foreign: dict[str, Any], message: str
) -> None:
    port = one_model(answer(), answer(**foreign))
    swallow(port, ask(), ask("two"))
    with pytest.raises(RecordRefused, match=message):
        port.settle()


def test_a_usage_limit_after_a_verdict_pauses_and_nothing_more_is_asked() -> None:
    scripted = Scripted(answer(), LLMError(LIMIT, "again at\n5"), answer())
    port = OneModel(scripted, IDENTITY, purposes=frozenset({"verdict"}))
    port.complete(ask(seed=1))
    with pytest.raises(SystemPaused, match=r"limit of the model is reached \(again at\\n5\)$"):
        port.complete(ask(seed=2))
    # The same question again: a limit is not made good by a retry.
    swallow(port, ask(seed=2), ask(model_id="other-2"))
    with pytest.raises(SystemPaused, match="usage limit") as raised:
        port.settle()
    assert raised.value.__cause__ is None
    assert len(scripted.steps) == 1


@pytest.mark.parametrize(
    ("failure", "ending", "message"),
    [
        (LLMError(UNAVAILABLE, "down\n"), SystemPaused, r"reached: unavailable \(down\\n\)$"),
        (LLMError(TIMEOUT, "slow\n"), UnansweredCall, r"answer: 1, .*: timeout \(slow\\n\)$"),
        (LLMError(RATE), UnansweredCall, r"answer: 1, the first: rate_limit \(rate_limit\)$"),
        # The text of an error that nobody expected is not repeated.
        (ValueError("secret"), UnansweredCall, "answer: 1, the first: ValueError$"),
    ],
)
def test_a_call_without_an_answer_ends_the_review(
    failure: Exception, ending: type[EvalError], message: str
) -> None:
    port = one_model(failure, answer())
    with pytest.raises(type(failure)) as raised:
        port.complete(ask())
    assert raised.value is failure
    # An answer to another question does not make it good.
    port.complete(ask("two"))
    with pytest.raises(ending, match=message):
        port.settle()


@pytest.mark.parametrize("failure", [LLMError(UNAVAILABLE), LLMError(TIMEOUT), LLMError(RATE)])
def test_an_error_that_a_retry_made_good_changes_nothing(failure: Exception) -> None:
    port = one_model(failure, failure, answer())
    swallow(port, ask(), ask(), ask())
    port.settle()


def test_a_good_answer_before_the_error_does_not_make_it_good() -> None:
    port = one_model(answer(), LLMError(TIMEOUT))
    swallow(port, ask(), ask())
    with pytest.raises(UnansweredCall):
        port.settle()


def test_an_answer_to_another_seed_or_purpose_is_not_a_retry() -> None:
    port = one_model(LLMError(TIMEOUT), answer(), purposes=frozenset({"verdict"}))
    swallow(port, ask(seed=1), ask(seed=2))
    with pytest.raises(UnansweredCall):
        port.settle()
    port = one_model(LLMError(TIMEOUT), answer(), purposes=frozenset({"verdict", "proof"}))
    swallow(port, ask(), ask(purpose="proof"))
    with pytest.raises(UnansweredCall):
        port.settle()


def test_the_last_error_of_a_question_counts_and_a_pause_comes_before_a_failure() -> None:
    port = one_model(LLMError(UNAVAILABLE), LLMError(TIMEOUT))
    swallow(port, ask(), ask())
    with pytest.raises(UnansweredCall, match="answer: 1,"):
        port.settle()
    port = one_model(LLMError(TIMEOUT), LLMError(UNAVAILABLE))
    swallow(port, ask("one"), ask("two"))
    with pytest.raises(SystemPaused):
        port.settle()


def test_a_purpose_that_is_left_out_is_declined_without_a_call() -> None:
    port = one_model()
    for purpose in ("patch", "proof"):
        with pytest.raises(LLMError) as raised:
            port.complete(ask(purpose=purpose))
        assert raised.value.kind is UNAVAILABLE
    port.settle()
    assert port.totals() == ()


def test_start_forgets_the_review_before() -> None:
    port = one_model(LLMError(TIMEOUT), LLMError(LIMIT), answer())
    swallow(port, ask(), ask("two"))
    port.start()
    assert port.totals() == ()
    port.settle()
    port.complete(ask("three"))
    port.settle()


def test_what_the_calls_used_is_added_up_per_purpose(monkeypatch: pytest.MonkeyPatch) -> None:
    # Each call takes the difference of two: 2, 3, 0.5 and 4 seconds.
    clock = iter([10.0, 12.0, 20.0, 23.0, 30.0, 30.5, 40.0, 44.0])
    monkeypatch.setattr(model_port, "monotonic", lambda: next(clock))
    port = one_model(
        answer(input_tokens=100, output_tokens=7, cost_usd_estimate=0.25),
        answer(input_tokens=30, output_tokens=5, cost_usd_estimate=1.0),
        LLMError(TIMEOUT),
        answer(input_tokens=11, output_tokens=2, cost_usd_estimate=0.0),
        purposes=frozenset({"verdict", "patch"}),
    )
    swallow(port, ask(), ask("p", purpose="patch"), ask("two"), ask("two"))
    port.settle()
    assert port.totals() == (
        PurposeTotals("verdict", 3, 111, 9, 0.25, 6.5),
        PurposeTotals("patch", 1, 30, 5, 1.0, 3.0),
    )


@pytest.mark.parametrize("cost", [None, float("nan"), float("inf"), -1.0])
def test_a_value_that_one_answer_leaves_out_makes_the_sum_unknown(cost: float | None) -> None:
    port = one_model(
        answer(input_tokens=100, output_tokens=7, cost_usd_estimate=0.25),
        answer(input_tokens=0, output_tokens=5, cost_usd_estimate=cost),
    )
    swallow(port, ask(), ask("two"))
    [totals] = port.totals()
    assert (totals.calls, totals.input_tokens, totals.output_tokens) == (2, None, 12)
    assert totals.api_equivalent_usd is None


def test_without_any_answer_no_sum_is_stated() -> None:
    port = one_model(LLMError(TIMEOUT))
    swallow(port, ask())
    [totals] = port.totals()
    assert (totals.calls, totals.input_tokens, totals.output_tokens) == (1, None, None)
    assert totals.api_equivalent_usd is None


def reviews_with(port: OneModel, make_record: MakeRecord) -> Callable[..., Review]:
    """A review that swallows the error of its one call and still gives a record."""

    def review(place: int, pull_request: PullRequestMaterial) -> Review:
        port.start()
        swallow(port, ask(f"case {place}"))
        port.settle()
        return Review(make_record(pull_request))

    return review


def test_a_run_stores_no_score_for_a_missing_answer(
    run_script: RunScript, make_record: MakeRecord
) -> None:
    port = one_model(answer(), LLMError(TIMEOUT), LLMError(LIMIT))
    stored = run_script("e1", [True] * 4, reviews_with(port, make_record), model=IDENTITY)
    kinds = [stored.kind(case.case.case_id) for case in stored.description.cases]
    assert kinds == [OutcomeKind.COMPLETED, OutcomeKind.FAILED, None, None]


@pytest.mark.xfail(
    strict=True,
    raises=pytest.fail.Exception,
    reason="the loop stores a refusal that a system raises itself as a failure and goes on",
)
def test_a_foreign_answer_ends_the_run(run_script: RunScript, make_record: MakeRecord) -> None:
    port = one_model(answer(model_id="other-2"), answer())
    with pytest.raises(RecordRefused):
        run_script("e1", [True] * 2, reviews_with(port, make_record), model=IDENTITY)
