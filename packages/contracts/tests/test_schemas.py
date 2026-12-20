"""Contracts round-trip through their JSON Schemas (spec 5.8 item 1, the cheap part)."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from crossguard_contracts import (
    SCHEMA_VERSION,
    AuditEvent,
    AutoDismiss,
    CorroborationCheck,
    Disposition,
    Finding,
    FindingVerdict,
    LineRange,
    Manifest,
    PolicyInput,
    Verdict,
    new_event_id,
)
from crossguard_contracts.export import CONTRACTS, load_schema, stale_schemas
from crossguard_testkit import examples

EXAMPLES = examples.all_examples()


def test_every_contract_has_an_example() -> None:
    assert set(EXAMPLES) == set(CONTRACTS)


def test_committed_schemas_match_the_models() -> None:
    assert stale_schemas() == [], "run: uv run python -m crossguard_contracts.export"


@pytest.mark.parametrize("name", sorted(CONTRACTS))
def test_round_trip_through_json_schema(name: str) -> None:
    model = CONTRACTS[name]
    example = EXAMPLES[name]
    assert type(example) is model
    schema = load_schema(name)
    Draft202012Validator.check_schema(schema)

    as_json = example.model_dump_json()
    document = json.loads(as_json)
    Draft202012Validator(schema).validate(document)  # pyright: ignore[reportUnknownMemberType]
    assert document["schema_version"] == SCHEMA_VERSION
    assert model.model_validate_json(as_json) == example


@pytest.mark.parametrize("name", sorted(CONTRACTS))
def test_unknown_fields_are_rejected(name: str) -> None:
    document = json.loads(EXAMPLES[name].model_dump_json())
    document["not_in_the_contract"] = 1
    validator = Draft202012Validator(load_schema(name))
    assert list(validator.iter_errors(document))  # pyright: ignore[reportUnknownMemberType]
    with pytest.raises(ValidationError):
        CONTRACTS[name].model_validate(document)


def test_finding_class_is_serialised_as_class() -> None:
    document = json.loads(examples.finding().model_dump_json())
    assert document["class"] == "sast"
    assert "finding_class" not in document
    assert Finding.model_validate(document).finding_class.value == "sast"


def test_false_positive_needs_a_reason_code() -> None:
    with pytest.raises(ValidationError):
        FindingVerdict(
            finding_id="f",
            disposition=Disposition.FALSE_POSITIVE,
            cited_file="a.py",
            cited_lines=LineRange(start=1, end=1),
            cited_symbol="f",
            evidence_quote="x",
            rationale="",
        )


def test_rationale_is_capped() -> None:
    document = json.loads(examples.verdict().model_dump_json())
    document["verdicts"][0]["rationale"] = "x" * 281
    with pytest.raises(ValidationError):
        Verdict.model_validate(document)


def test_auto_dismiss_can_only_be_tightened() -> None:
    c1, c2, c3 = (
        CorroborationCheck.C1_GROUNDING,
        CorroborationCheck.C2_REASON_CHECK,
        CorroborationCheck.C3_STABILITY,
    )
    assert AutoDismiss(medium=[c1, c2]).medium == [c1, c2]
    with pytest.raises(ValidationError):
        AutoDismiss(high=[c1, c3])
    with pytest.raises(ValidationError):
        AutoDismiss(low=[])


def test_manifest_defaults() -> None:
    manifest = Manifest()
    protected = manifest.effective_protected_files()
    assert "security-arch.yaml" in protected
    assert ".github/workflows/**" in protected
    assert examples.manifest().effective_protected_files()[-1] == "pyproject.toml"


def test_policy_input_has_no_field_for_session_labels() -> None:
    document = json.loads(examples.policy_input().model_dump_json())
    document["labels"] = ["clean"]
    with pytest.raises(ValidationError):
        PolicyInput.model_validate(document)


def test_audit_event_hash_covers_every_other_field() -> None:
    event = examples.audit_event()
    assert event.hash_is_valid()
    assert not event.model_copy(update={"seq": 1}).hash_is_valid()
    assert new_event_id().version == 7
    with pytest.raises(ValidationError):
        AuditEvent.model_validate(
            {**event.model_dump(mode="json"), "event_id": "6f1c2d3e-4b5a-4c6d-8e7f-001122334455"}
        )
