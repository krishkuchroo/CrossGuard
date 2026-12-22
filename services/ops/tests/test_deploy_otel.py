"""The collector's files say what ``names`` says. No collector is started here."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Final, cast

import pytest
import yaml

from crossguard_ops import names
from crossguard_ops.telemetry import ReviewIds

DEPLOY: Final = Path(__file__).resolve().parents[3] / "deploy"
OTEL: Final = DEPLOY / "otel"
EXPORTS: Final = ("export-cloud.yaml", "export-local.yaml")
SECRET_FILE: Final = "/run/secrets/grafana_otlp_auth"

Tree = dict[str, Any]


def load(name: str) -> Tree:
    return cast(Tree, yaml.safe_load((OTEL / name).read_text(encoding="utf-8")))


def merged(first: Tree, second: Tree) -> Tree:
    """As the collector merges two files: maps are joined, everything else is replaced."""
    result = dict(first)
    for key, value in second.items():
        old = result.get(key)
        both = isinstance(old, dict) and isinstance(value, dict)
        result[key] = merged(cast(Tree, old), cast(Tree, value)) if both else value
    return result


BASE: Final = load("base.yaml")
REDACTION: Final = cast(Tree, BASE["processors"]["redaction"])
BLOCKED: Final = cast(list[str], REDACTION["blocked_values"])

# ---------------------------------------------------------------- the collector


def test_the_collector_lets_through_exactly_the_span_attributes() -> None:
    allowed = cast(list[str], REDACTION["allowed_keys"])
    assert set(allowed) == {*names.ATTRIBUTES, "service.name"}
    assert allowed == sorted(set(allowed))
    assert REDACTION["allow_all_keys"] is False
    assert REDACTION["summary"] == "silent"


def test_traces_are_redacted_before_they_are_sampled_and_sent() -> None:
    pipelines = BASE["service"]["pipelines"]
    assert pipelines["traces"]["processors"] == [
        "memory_limiter",
        "redaction",
        "probabilistic_sampler",
        "batch",
    ]
    assert pipelines["metrics"]["processors"] == ["memory_limiter", "batch"]


@pytest.mark.parametrize("export", EXPORTS)
def test_every_part_a_pipeline_names_is_defined(export: str) -> None:
    config = merged(BASE, load(export))
    pipelines = cast(dict[str, dict[str, list[str]]], config["service"]["pipelines"])
    assert set(pipelines) == {"traces", "metrics"}
    for pipeline in pipelines.values():
        for part in ("receivers", "processors", "exporters"):
            assert pipeline[part]
            assert set(pipeline[part]) <= set(config[part])
    extensions = set(config.get("extensions", {}))
    assert set(config["service"].get("extensions", [])) == extensions
    for exporter in cast(dict[str, Tree], config["exporters"]).values():
        if "auth" in exporter:
            assert exporter["auth"]["authenticator"] in extensions


def test_only_the_cloud_export_names_the_token_file_and_no_file_holds_a_token() -> None:
    holders = {p.name for p in OTEL.iterdir() if SECRET_FILE in p.read_text(encoding="utf-8")}
    assert holders == {"export-cloud.yaml"}
    for path in OTEL.iterdir():
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"(?i)authorization|headers:|\btoken:|password:", text), path.name
        assert not re.search(r"(?i)\b(basic|bearer) [A-Za-z0-9+/=]{12,}", text), path.name


def credentials() -> list[str]:
    """Built here, so that nothing in the repository looks like a token."""
    jwt = ".".join(("ey" + "J" + "a" * 12, "ey" + "J" + "b" * 12, "c" * 12))
    return [
        *("gh" + kind + "_" + "a" * 36 for kind in "pousr"),
        "gh" + "s_" + "1" * 6 + "_" + jwt,
        "github" + "_pat_" + "a" * 40,
        "sk-" + "ant-" + "a" * 30,
        "gl" + "c_" + "a" * 40,
        "gl" + "sa_" + "a" * 40,
        jwt,
        "-----BEGIN " + "RSA PRIVATE KEY-----\n" + "a" * 20,
        "-----BEGIN " + "PRIVATE KEY-----\n" + "a" * 20,
        "AK" + "IA" + "A" * 16,
        "postgresql://" + "user:" + "a" * 8 + "@postgres:5432/db",
    ]


def test_a_credential_is_masked_in_full() -> None:
    used: set[str] = set()
    for sample in credentials():
        rest = f"x {sample}"
        for pattern in BLOCKED:
            rest, count = re.subn(pattern, "****", rest)
            if count:
                used.add(pattern)
        assert "aaaa" not in rest and "AAAA" not in rest and "bbbb" not in rest
        assert "****" in rest
    assert used == set(BLOCKED), "a pattern without a sample"


def test_ids_and_names_are_not_masked() -> None:
    commit = "0123456789abcdef" * 2 + "01234567"
    run_id = f"pr:acme/payments-service:42:{commit}:1"
    values = [
        run_id,
        commit,
        "acme/payments-service",
        "claude-opus-4-5-20251101",
        names.ROOT_SPAN,
        names.WEBHOOK_SPAN,
        names.SANDBOX_SPAN,
        *names.STAGE_SPANS.values(),
        *(names.SCAN_PREFIX + scanner for scanner in names.SCANNERS),
        *names.ATTRIBUTES,
        *names.METRICS,
    ]
    for value in values:
        assert not [pattern for pattern in BLOCKED if re.search(pattern, value)], value
    assert ReviewIds.from_run_id(run_id) is not None


def test_the_patterns_use_nothing_that_re2_lacks() -> None:
    for pattern in BLOCKED:
        assert not re.search(r"\(\?|\\[1-9]|[*+?}]\+", pattern), pattern
