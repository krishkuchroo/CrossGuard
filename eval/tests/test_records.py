"""What a record has to name before it may stand in a run, and before it is counted."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Finding,
    FindingKind,
    Novelty,
    Provider,
    RunAttempt,
    RunRecord,
    VerdictEnvelope,
)
from crossguard_eval.records import RecordRefused, check_record
from crossguard_eval.system import ModelIdentity, SystemIdentity
from crossguard_testkit import examples

type MakeFinding = Callable[..., Finding]
type Changes = dict[str, Any]

GIVEN = RunAttempt(repo="some-owner/some-name", pr_number=3, head_sha="a" * 40, attempt=2)
MODEL = ModelIdentity(
    provider=Provider.CLAUDE_SUBSCRIPTION, model_id="example-model-1", prompt_version="verifier-0"
)
WITH_MODEL = SystemIdentity(
    name="scripted", version="1", rule_revision="1", model=MODEL, has_gate=True
)
WITHOUT_MODEL = WITH_MODEL.model_copy(update={"model": None})
NO_MODEL_NAMED = {"model_id": None, "prompt_version": None}


def with_analysis() -> RunRecord:
    """Accepted from a system with a model: one call, one finding and one decision."""
    return examples.run_record().model_copy(update={"run": GIVEN})


def without_analysis() -> RunRecord:
    """Accepted from a system without a model: only the scanners found something."""
    return with_analysis().model_copy(
        update={
            "analysis_obtained": False,
            "analysis_not_obtained_reason": AnalysisNotObtainedReason.PROVIDER_FAILED,
            "verdict_envelopes": [],
            "decisions": [examples.decision_record().model_copy(update=NO_MODEL_NAMED)],
        }
    )


def changed(record: RunRecord, changes: Changes) -> RunRecord:
    """The record with other values. The contract itself has nothing against it."""
    other = record.model_copy(update=changes)
    assert other != record
    assert RunRecord.model_validate_json(other.model_dump_json()) == other
    return other


def of_run(**changes: object) -> Changes:
    return {"run": GIVEN.model_copy(update=changes)}


def envelope(**changes: object) -> VerdictEnvelope:
    return examples.verdict_envelope().model_copy(update=changes)


def decided(**changes: object) -> Changes:
    return {"decisions": [examples.decision_record().model_copy(update=changes)]}


def test_a_record_of_this_run_is_accepted() -> None:
    check_record(with_analysis(), WITH_MODEL, GIVEN)
    check_record(without_analysis(), WITHOUT_MODEL, GIVEN)
    # A model that was not asked, or did not answer, has nothing to name.
    check_record(without_analysis(), WITH_MODEL, GIVEN)
    check_record(changed(with_analysis(), decided(**NO_MODEL_NAMED)), WITH_MODEL, GIVEN)


@pytest.mark.parametrize(
    ("changes", "rule"),
    [
        (of_run(repo="some-owner/other"), "repository some-owner/other, not some-owner/some-name"),
        (of_run(pr_number=4), "pull request 4, not 3"),
        (of_run(head_sha="b" * 40), f"head commit {'b' * 40}, not {'a' * 40}"),
        (of_run(attempt=1), "attempt 1, not 2"),
        (
            {"verdict_envelopes": [envelope(provider=Provider.OLLAMA)]},
            "provider ollama, not claude_subscription",
        ),
        ({"verdict_envelopes": [envelope(model_id="other")]}, "model other, not example-model-1"),
        (
            {"verdict_envelopes": [envelope(prompt_version="other")]},
            "prompt version other, not verifier-0",
        ),
        # The first call is as declared, the second is the fallback.
        (
            {"verdict_envelopes": [envelope(), envelope(provider=Provider.OLLAMA)]},
            "provider ollama, not claude_subscription",
        ),
        (decided(model_id="other"), "model other, not example-model-1"),
        (decided(prompt_version="other"), "prompt version other, not verifier-0"),
        ({"verdict_envelopes": []}, "analysis was obtained, but has no verdict"),
    ],
)
def test_a_record_that_breaks_one_rule_is_refused(changes: Changes, rule: str) -> None:
    with pytest.raises(RecordRefused) as caught:
        check_record(changed(with_analysis(), changes), WITH_MODEL, GIVEN)
    assert rule in str(caught.value)


@pytest.mark.parametrize(
    ("changes", "what"),
    [
        ({"verdict_envelopes": [envelope()]}, "a verdict of a model"),
        ({"analysis_obtained": True, "analysis_not_obtained_reason": None}, "an obtained analysis"),
        (decided(model_id="other", prompt_version=None), "a decision that names a model"),
        (decided(model_id=None, prompt_version="other"), "a decision that names a model"),
    ],
)
def test_a_system_without_a_model_shows_no_trace_of_one(changes: Changes, what: str) -> None:
    with pytest.raises(RecordRefused) as caught:
        check_record(changed(without_analysis(), changes), WITHOUT_MODEL, GIVEN)
    assert f"holds {what}, but the system declares no model" in str(caught.value)


def test_a_finding_of_a_model_needs_a_model(make_finding: MakeFinding) -> None:
    resolved = dict(examples.finding())
    parts = {name: resolved[name] for name in ("resolution", "resolution_reason")}
    more = make_finding("other:0", kind=FindingKind.LLM_NET_NEW, **parts)
    record = changed(without_analysis(), {"findings": [examples.finding(), more]})
    check_record(record, WITH_MODEL, GIVEN)
    with pytest.raises(RecordRefused, match="holds a finding of a model, but the system declares"):
        check_record(record, WITHOUT_MODEL, GIVEN)


def test_a_gate_resolves_every_finding(make_finding: MakeFinding) -> None:
    findings = [examples.finding(), make_finding("other:0")]
    record = changed(with_analysis(), {"findings": findings})
    check_record(record, WITH_MODEL.model_copy(update={"has_gate": False}), GIVEN)
    with pytest.raises(RecordRefused, match="a new finding without a resolution"):
        check_record(record, WITH_MODEL, GIVEN)


def test_a_gate_decides_nothing_about_an_old_finding(make_finding: MakeFinding) -> None:
    old = make_finding("other:0", novelty=Novelty.PRE_EXISTING)
    record = changed(with_analysis(), {"findings": [examples.finding(), old]})
    check_record(record, WITH_MODEL, GIVEN)


def test_what_a_record_names_is_escaped_and_cut_in_the_message() -> None:
    for changes in (of_run(repo="a\n\x1b[2J" + "x" * 10_000), decided(model_id="\u202e\n")):
        with pytest.raises(RecordRefused) as caught:
            check_record(changed(with_analysis(), changes), WITH_MODEL, GIVEN)
        message = str(caught.value)
        assert message.isascii()
        assert message.isprintable()
        assert len(message) < 400
