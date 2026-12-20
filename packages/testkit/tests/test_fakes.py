"""The fakes behave as scripted."""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from crossguard_contracts import PolicyOutcome, Verdict
from crossguard_contracts.export import load_schema
from crossguard_pipeline import LLMError, LLMErrorKind, LLMRequest
from crossguard_testkit import (
    MALFORMED_NOT_JSON,
    MALFORMED_TRUNCATED,
    MALFORMED_UNKNOWN_ENUM,
    MALFORMED_WRONG_SHAPE,
    FakeLLM,
    FakePDP,
    PDPUnavailable,
    deny_tool,
    examples,
    prompt_when_tainted,
)
from crossguard_testkit.fixtures import SCANNERS, load_sarif

REQUEST = LLMRequest(
    purpose="verdict",
    system_prompt="s",
    input_text="i",
    json_schema=load_schema("verdict"),
    model_id="example-model-1",
)


def test_fake_llm_replays_its_script_in_order() -> None:
    llm = FakeLLM([examples.verdict(), LLMError(LLMErrorKind.RATE_LIMIT)])
    first = llm.complete(REQUEST)
    assert Verdict.model_validate_json(first.raw_output) == examples.verdict()
    with pytest.raises(LLMError) as raised:
        llm.complete(REQUEST)
    assert raised.value.kind is LLMErrorKind.RATE_LIMIT
    with pytest.raises(LLMError) as exhausted:
        llm.complete(REQUEST)
    assert exhausted.value.kind is LLMErrorKind.UNAVAILABLE
    assert len(llm.requests) == 3


@pytest.mark.parametrize(
    "raw",
    [MALFORMED_NOT_JSON, MALFORMED_TRUNCATED, MALFORMED_WRONG_SHAPE, MALFORMED_UNKNOWN_ENUM],
)
def test_malformed_outputs_fail_verdict_validation(raw: str) -> None:
    response = FakeLLM([raw]).complete(REQUEST)
    assert response.raw_output == raw
    with pytest.raises(ValidationError):
        Verdict.model_validate_json(response.raw_output)


def test_fake_pdp_rules_and_monotonic_labels() -> None:
    pdp = FakePDP([deny_tool("Bash"), prompt_when_tainted("git_push")])
    push = examples.policy_input()
    assert pdp.decide(push).decision is PolicyOutcome.ALLOW
    assert pdp.decide(push.model_copy(update={"tool": "Bash"})).decision is PolicyOutcome.DENY
    pdp.add_label("root-1", "tainted")
    assert pdp.decide(push).decision is PolicyOutcome.REQUIRE_APPROVAL
    no_token = push.model_copy(update={"root_session": None})
    assert pdp.decide(no_token).decision is PolicyOutcome.REQUIRE_APPROVAL
    assert len(pdp.calls) == 4
    assert not hasattr(pdp, "remove_label")


def test_fake_pdp_can_be_switched_off() -> None:
    pdp = FakePDP()
    pdp.available = False
    with pytest.raises(PDPUnavailable):
        pdp.decide(examples.policy_input())


@pytest.mark.parametrize("scanner", SCANNERS)
def test_sarif_fixtures_are_labelled_placeholder(scanner: str) -> None:
    sarif = load_sarif(scanner)
    assert sarif["version"] == "2.1.0"
    run = json.loads(json.dumps(sarif))["runs"][0]
    assert run["properties"]["placeholder"] is True
    assert len(run["results"]) == 1
