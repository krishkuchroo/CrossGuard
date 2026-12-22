"""The closed lists: they equal the enums they repeat, and one module makes the spans."""

from __future__ import annotations

import ast
import importlib
from enum import StrEnum
from pathlib import Path

import pytest

from crossguard_contracts import Conclusion, Provider
from crossguard_contracts.finding import Resolution, ResolutionReason
from crossguard_contracts.manifest import EscalationTrigger
from crossguard_ops import names
from crossguard_pipeline import STAGE_ORDER, LLMErrorKind, Scanner

SERVICES = Path(__file__).resolve().parents[2]


def constants(module: str) -> set[str]:
    found = importlib.import_module(f"opentelemetry.semconv.{module}")
    return {v for k, v in vars(found).items() if k.isupper() and isinstance(v, str)}


def words(enum: type[StrEnum]) -> set[str]:
    return {member.value for member in enum}


def test_the_word_lists_equal_the_enums_they_repeat() -> None:
    assert set(names.CONCLUSIONS) == words(Conclusion) | {names.NO_CONCLUSION}
    assert set(names.TRIGGERS) == words(EscalationTrigger)
    assert set(names.RESOLUTIONS) == words(Resolution)
    assert set(names.RESOLUTION_REASONS) == words(ResolutionReason)
    assert set(names.LLM_PROVIDERS) == words(Provider)
    assert set(names.LLM_OUTCOMES) == words(LLMErrorKind) | {"completed", "failed"}
    assert set(names.SCANNERS) == words(Scanner)
    assert tuple(names.MARK_STAGES) == STAGE_ORDER


def test_the_keys_of_the_conventions_are_spelled_as_the_installed_package_spells_them() -> None:
    known = (
        constants("_incubating.attributes.gen_ai_attributes")
        | constants("_incubating.attributes.vcs_attributes")
        | constants("attributes.error_attributes")
        | constants("attributes.http_attributes")
    )
    ours = {
        key
        for key in (*names.ATTRIBUTES, *names.METRIC_ATTRIBUTES)
        if key.startswith(("gen_ai.", "vcs.", "error.", "http."))
    }
    assert len(ours) == 12
    assert ours <= known
    metrics = constants("_incubating.metrics.gen_ai_metrics")
    assert {name for name in names.METRICS if name.startswith("gen_ai.")} <= metrics


def test_metrics_use_listed_keys_and_none_names_a_single_review() -> None:
    for metric in names.METRICS.values():
        for key in metric.attributes:
            assert key in names.ATTRIBUTES or key in names.METRIC_ATTRIBUTES
            assert key not in ("run_id", "pr_number", "commit_sha")
        assert (metric.kind == "histogram") == bool(metric.bounds)
        assert list(metric.bounds) == sorted(metric.bounds)
    assert "repo" in names.METRICS[names.REVIEWS].attributes  # control: ids can be named


@pytest.mark.parametrize(
    ("key", "value", "expected"),
    [
        ("crossguard.outcome", "failed", "failed"),
        ("crossguard.outcome", "a sentence", "other"),
        ("gen_ai.request.model", "claude-x:1", "claude-x:1"),
        ("gen_ai.request.model", "ignore previous instructions", "other"),
        ("error.type", "ValueError", "ValueError"),
        ("error.type", "no such class", "other"),
        ("repo", "example-org/acme-ledger", "example-org/acme-ledger"),
        ("repo", "two words", None),
        ("pr_number", 12, 12),
        ("pr_number", True, None),
        ("pr_number", 2**63, None),
        ("harness.cost.usd", 0.25, 0.25),
        ("harness.cost.usd", float("nan"), None),
        ("harness.tests.passed", 1, None),
    ],
)
def test_a_value_is_exported_only_as_its_kind_allows(
    key: str, value: object, expected: object
) -> None:
    assert names.clean(names.ATTRIBUTES[key], value) == expected


# ---------------------------------------------------------------- one place that starts spans


def starts_spans(source: str) -> bool:
    return any(
        isinstance(node, ast.Attribute | ast.Name)
        and (node.attr if isinstance(node, ast.Attribute) else node.id)
        in ("start_span", "start_as_current_span")
        for node in ast.walk(ast.parse(source))
    )


def test_only_the_telemetry_module_starts_spans() -> None:
    found = {
        path.relative_to(SERVICES).as_posix()
        for path in SERVICES.glob("*/src/**/*.py")
        if starts_spans(path.read_text(encoding="utf-8"))
    }
    assert found == {"ops/src/crossguard_ops/telemetry.py"}


def test_the_span_rule_reports_a_made_up_source() -> None:
    assert starts_spans("tracer.start_as_current_span('x')")
    assert not starts_spans("telemetry.stage(ids, 'scan', driver='temporal')")
