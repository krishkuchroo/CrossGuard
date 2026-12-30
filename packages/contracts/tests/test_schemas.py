"""Contracts round-trip through their JSON Schemas (spec 5.8 item 1, the cheap part)."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from crossguard_contracts import (
    DEFAULT_SEVERITY_MAP,
    SCHEMA_VERSION,
    AgentDecisionRecord,
    AuditEvent,
    AutoDismiss,
    CorroborationCheck,
    DecisionRecord,
    Disposition,
    Finding,
    FindingKind,
    FindingVerdict,
    GateMode,
    LineRange,
    Manifest,
    McpServer,
    PolicyDecision,
    PolicyInput,
    PolicyOutcome,
    ProofTest,
    RunRecord,
    Severity,
    SurfaceClass,
    Verdict,
    match_path,
    new_event_id,
    seal_event,
    verify_stored_chain,
    verify_stored_event,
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


def test_citations_are_required_only_for_claims() -> None:
    assert FindingVerdict(finding_id="f", disposition=Disposition.NEEDS_HUMAN).cited_file is None
    with pytest.raises(ValidationError):
        FindingVerdict(finding_id="f", disposition=Disposition.TRUE_POSITIVE)
    document = json.loads(examples.verdict().model_dump_json())
    del document["net_new_findings"][0]["cwe"]
    with pytest.raises(ValidationError):
        Verdict.model_validate(document)


def test_duplicate_verdicts_are_rejected() -> None:
    document = json.loads(examples.verdict().model_dump_json())
    document["verdicts"].append(document["verdicts"][0])
    with pytest.raises(ValidationError):
        Verdict.model_validate(document)


@pytest.mark.parametrize(
    "test_file", ["/tmp/test_x.py", "../test_x.py", "tests/../../x.py", "tests/x.txt", "a//x.py"]
)
def test_proof_test_file_stays_inside_the_repository(test_file: str) -> None:
    with pytest.raises(ValidationError):
        ProofTest(target_finding_id="llm-1", test_file=test_file, test_source="x = 1\n")


def _finding_document() -> dict[str, object]:
    document: dict[str, object] = json.loads(examples.finding().model_dump_json())
    return document


def test_scanner_finding_needs_a_location() -> None:
    for field in ("file", "lines"):
        with pytest.raises(ValidationError):
            Finding.model_validate({**_finding_document(), field: None})
    coverage = {
        **_finding_document(),
        "source": "coverage",
        "class": "policy",
        "kind": FindingKind.TOOL_TIMEOUT.value,
        "file": None,
        "lines": None,
    }
    assert Finding.model_validate(coverage).file is None


def test_finding_id_and_resolution_rules() -> None:
    with pytest.raises(ValidationError):
        Finding.model_validate({**_finding_document(), "finding_id": "3f2a9c 0"})
    with pytest.raises(ValidationError):
        Finding.model_validate({**_finding_document(), "resolution_reason": None})
    with pytest.raises(ValidationError):
        Finding.model_validate({**_finding_document(), "class": "sca"})


def test_decision_must_match_its_subject() -> None:
    document = json.loads(examples.decision_record().model_dump_json())
    with pytest.raises(ValidationError):
        DecisionRecord.model_validate({**document, "decision": "success"})
    with pytest.raises(ValidationError):
        DecisionRecord.model_validate({**document, "rule_id": "has space"})
    with pytest.raises(ValidationError):
        DecisionRecord.model_validate({**document, "patch_release": None})


def test_agent_copy_carries_only_what_an_agent_may_see() -> None:
    record = examples.decision_record()
    assert record.agent_copy().accepted_patch == record.accepted_patch

    document = json.loads(record.model_dump_json())
    withheld = DecisionRecord.model_validate(
        {
            **document,
            "patch_release": "person_only",
            "waiver": {"kind": "waive", "approver_id": 1001, "reason": "r", "comment_id": 1},
        }
    ).agent_copy()
    assert withheld.accepted_patch is None
    assert withheld.requires_person
    assert "waiver" not in AgentDecisionRecord.model_fields
    assert "suggested_patch" not in AgentDecisionRecord.model_fields

    leaked = {
        **json.loads(withheld.model_dump_json()),
        "accepted_patch": document["accepted_patch"],
    }
    with pytest.raises(ValidationError):
        AgentDecisionRecord.model_validate(leaked)

    suggestion = {**document, "accepted_patch": None, "patch_release": None}
    suggestion["suggested_patch"] = document["accepted_patch"]
    assert DecisionRecord.model_validate(suggestion).agent_copy().accepted_patch is None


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
    assert manifest.gate.mode is GateMode.ENFORCE
    protected = manifest.effective_protected_files()
    assert "security-arch.yaml" in protected
    assert ".github/workflows/**" in protected
    assert manifest.is_protected("services/api/CLAUDE.md")
    assert manifest.is_protected("CLAUDE.local.md")
    assert not manifest.is_protected("app/main.py")
    assert examples.manifest().effective_protected_files()[-1] == "pyproject.toml"


def test_manifest_rejects_duplicate_ids_and_changed_trust() -> None:
    document = json.loads(examples.manifest().model_dump_json())
    rules = document["rules"]
    with pytest.raises(ValidationError):
        Manifest.model_validate({**document, "rules": [*rules, rules[0]]})
    routes = document["routes"]
    repeated = {**routes, "rules": [*routes["rules"], routes["rules"][0]]}
    with pytest.raises(ValidationError):
        Manifest.model_validate({**document, "routes": repeated})
    clash = {**rules[0], "id": routes["rules"][0]["id"]}
    with pytest.raises(ValidationError):
        Manifest.model_validate({**document, "rules": [*rules, clash]})
    with pytest.raises(ValidationError):
        Manifest.model_validate({**document, "trust": {"web": True}})
    with pytest.raises(ValidationError):
        Manifest.model_validate({**document, "protected_files": ["../outside"]})


def test_route_requirements_are_trust_anchors() -> None:
    manifest = Manifest.model_validate(
        {"routes": {"rules": [{"id": "r", "pattern": "/x/**", "requires": "app.auth.need"}]}}
    )
    assert manifest.trust_anchors.auth_dependencies == []
    assert manifest.effective_trust_anchors().auth_dependencies == ["app.auth.need"]


def test_public_routes_default_to_none_and_reject_duplicates() -> None:
    assert Manifest.model_validate({}).routes.public == []
    manifest = Manifest.model_validate({"routes": {"public": ["/healthz", "/login"]}})
    assert manifest.routes.public == ["/healthz", "/login"]
    with pytest.raises(ValidationError):
        Manifest.model_validate({"routes": {"public": ["/healthz", "/healthz"]}})
    with pytest.raises(ValidationError):
        Manifest.model_validate({"routes": {"public": [""]}})


def test_asks_first_defaults_to_none_and_names_only_tools_of_its_server() -> None:
    server = {
        "name": "browser",
        "image": "ghcr.io/example/browser",
        "image_digest": "sha256:" + "a" * 64,
        "tools": {"click": "1" * 64, "look": "2" * 64},
    }
    assert McpServer.model_validate(server).asks_first == []
    assert McpServer.model_validate(server | {"asks_first": ["click"]}).asks_first == ["click"]
    for refused in (["Click"], ["click", "click"], ["click", "type"], [""]):
        with pytest.raises(ValidationError):
            McpServer.model_validate(server | {"asks_first": refused})


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        ("CODEOWNERS", "CODEOWNERS", True),
        ("CODEOWNERS", "docs/CODEOWNERS", False),
        ("**/CLAUDE.md", "CLAUDE.md", True),
        ("**/CLAUDE.md", "a/b/CLAUDE.md", True),
        ("**/CLAUDE.md", "a/NOT_CLAUDE.md", False),
        (".github/workflows/**", ".github/workflows/ci.yml", True),
        (".github/workflows/**", ".github/workflows/sub/ci.yml", True),
        (".github/workflows/**", ".github/workflows", False),
        ("app/*.py", "app/db.py", True),
        ("app/*.py", "app/sub/db.py", False),
        ("app/**/db.py", "app/db.py", True),
        ("app/**/db.py", "app/x/y/db.py", True),
        ("app/?b.py", "app/db.py", True),
        ("app/db.py", "app/dbXpy", False),
        ("App/db.py", "app/db.py", False),
    ],
)
def test_match_path(pattern: str, path: str, expected: bool) -> None:
    assert match_path(pattern, path) is expected


@pytest.mark.parametrize("path", ["/etc/passwd", "a/../b", "./a", "a//b", ""])
def test_match_path_refuses_paths_that_are_not_normalised(path: str) -> None:
    with pytest.raises(ValueError, match="path"):
        match_path("**", path)


def test_surface_precedence() -> None:
    manifest = Manifest.model_validate(
        {
            "surfaces": [
                {"pattern": "tests/**", "surface": "test"},
                {"pattern": "tests/tools/**", "surface": "tooling"},
                {"pattern": "tests/live/**", "surface": "production"},
            ]
        }
    )
    assert manifest.surface_for("app/main.py") is SurfaceClass.PRODUCTION
    assert manifest.surface_for("tests/tools/gen.py") is SurfaceClass.TEST
    assert manifest.surface_for("tests/live/probe.py") is SurfaceClass.PRODUCTION


def test_policy_decision_effective_follows_mode() -> None:
    document = json.loads(examples.policy_decision().model_dump_json())
    audit_only = {**document, "mode": "audit_only", "effective_decision": "allow"}
    assert PolicyDecision.model_validate(audit_only).decision is PolicyOutcome.DENY
    with pytest.raises(ValidationError):
        PolicyDecision.model_validate({**document, "effective_decision": "allow"})
    with pytest.raises(ValidationError):
        PolicyInput.model_validate(
            {**json.loads(examples.policy_input().model_dump_json()), "arg_labels": ["made_up"]}
        )


def test_run_record_conclusions_follow_the_gate_mode() -> None:
    document = json.loads(examples.run_record().model_dump_json())
    with pytest.raises(ValidationError):
        RunRecord.model_validate({**document, "published_conclusion": "failure"})
    with pytest.raises(ValidationError):
        RunRecord.model_validate({**document, "analysis_not_obtained_reason": "ineligible"})


def test_policy_input_has_no_field_for_session_labels() -> None:
    document = json.loads(examples.policy_input().model_dump_json())
    document["labels"] = ["clean"]
    with pytest.raises(ValidationError):
        PolicyInput.model_validate(document)


def test_audit_event_is_verified_from_its_stored_json() -> None:
    event = examples.audit_event()
    stored = event.to_stored_json()
    assert verify_stored_event(stored)
    assert not verify_stored_event(stored.replace('"seq":0', '"seq":1'))
    assert not verify_stored_event("not json")

    second = seal_event(examples.audit_event_draft(), seq=1, prev_hash=event.hash)
    assert second.event_id != event.event_id
    assert second.event_id.version == 7
    assert verify_stored_chain([stored, second.to_stored_json()])
    assert not verify_stored_chain([second.to_stored_json()])
    assert not verify_stored_chain([stored, stored])

    assert new_event_id().version == 7
    with pytest.raises(ValidationError):
        AuditEvent.model_validate(
            {**event.model_dump(mode="json"), "event_id": "6f1c2d3e-4b5a-4c6d-8e7f-001122334455"}
        )


def test_an_unchecked_certificate_is_high_on_production_only() -> None:
    (rule,) = [rule for rule in DEFAULT_SEVERITY_MAP.rules if rule.cwe == "CWE-295"]
    assert rule.severity_on_production is Severity.HIGH
    assert rule.severity_elsewhere is None


def test_severity_map_has_one_rule_for_each_cwe_and_class() -> None:
    keys = [(rule.cwe, rule.finding_class) for rule in DEFAULT_SEVERITY_MAP.rules]
    assert len(keys) == len(set(keys))


def test_only_the_two_import_rules_keep_the_rating_of_the_tool() -> None:
    listed = [(rule.tool, rule.rule_id) for rule in DEFAULT_SEVERITY_MAP.tool_rated]
    assert listed == [("bandit", "B403"), ("bandit", "B404")]
