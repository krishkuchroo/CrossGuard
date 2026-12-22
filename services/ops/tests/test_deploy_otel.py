"""The collector and the dashboards use the names of ``names``. Neither is started here."""

from __future__ import annotations

import json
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


# ---------------------------------------------------------------- the dashboards

GRAFANA: Final = DEPLOY / "grafana"
DASHBOARDS: Final = ("github", "one-review", "policy", "queues", "reviews", "stages")

TEMPORAL: Final[dict[str, frozenset[str]]] = {
    "approximate_backlog_count": frozenset({"taskqueue", "task_type"}),
    "approximate_backlog_age_seconds": frozenset({"taskqueue", "task_type"}),
    "temporal_activity_schedule_to_start_latency_seconds_bucket": frozenset({"task_queue", "le"}),
    "temporal_workflow_task_schedule_to_start_latency_seconds_bucket": frozenset(
        {"task_queue", "le"}
    ),
    "temporal_worker_task_slots_available": frozenset({"task_queue", "worker_type"}),
    "temporal_worker_task_slots_used": frozenset({"task_queue", "worker_type"}),
    "temporal_num_pollers": frozenset({"task_queue", "poller_type"}),
}
"""Temporal's metrics and labels, from its source; not seen in a run."""

HARNESS: Final = {"harness_policy_decisions_total": frozenset({"harness_policy_decision"})}
"""What the harness is expected to send. Nothing sends it yet."""

FUNCTIONS: Final = frozenset(
    {"histogram_quantile", "increase", "max", "scalar", "sort_desc", "sum", "vector"}
)
OPERATORS: Final = frozenset({"and", "by", "on", "or"})


def underscored(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", name)


def spellings(name: str, metric: names.Metric) -> set[str]:
    """What Prometheus calls the series of ``metric``."""
    base = underscored(name)
    if metric.unit == "s":
        stems = {f"{base}_seconds"}
    elif metric.unit.startswith("{"):
        stems = {base}
    else:
        # Not checked whether such a unit is added when the name already ends in it.
        stems = {base, f"{base}_{metric.unit}"}
    ends = ("_total",) if metric.kind == "counter" else ("_bucket", "_sum", "_count")
    return {stem + end for stem in stems for end in ends}


def known_series() -> dict[str, frozenset[str]]:
    """Every series a query may name, with its labels."""
    known = {**TEMPORAL, **HARNESS}
    for name, metric in names.METRICS.items():
        labels = frozenset(underscored(key) for key in metric.attributes)
        for series in spellings(name, metric):
            known[series] = labels | {"le"} if series.endswith("_bucket") else labels
    return known


KNOWN: Final = known_series()
WORDS: Final = {
    underscored(key): kind.words | {names.OTHER}
    for key, kind in {**names.ATTRIBUTES, **names.METRIC_ATTRIBUTES}.items()
    if isinstance(kind, names.Words)
}


def promql_faults(query: str, legend: str = "") -> list[str]:
    """The names in a PromQL query that nothing exports."""
    faults: list[str] = []
    series: set[str] = set()
    labels: set[str] = set(re.findall(r"\{\{\s*(\w+)\s*\}\}", legend))
    for selector in re.findall(r"\{([^}]*)\}", query):
        matchers = re.findall(r'(\w+)\s*(?:=~|!~|!=|=)\s*"([^"]*)"', selector)
        for label, value in matchers:
            if label == "__name__":
                series |= set(value.split("|"))
                continue
            labels.add(label)
            if label in WORDS:
                faults += [w for w in value.split("|") if w not in WORDS[label]]
        if selector.count('"') != 2 * len(matchers):
            faults.append(selector)
    rest = re.sub(r"\{[^}]*\}|\[[^\]]*\]", " ", query)
    for group in re.findall(r"\b(?:by|on)\s*\(([^)]*)\)", rest):
        labels |= {part.strip() for part in group.split(",")}
    rest = re.sub(r"\b(by|on)\s*\([^)]*\)", " ", rest)
    for word, call in re.findall(r"\b([A-Za-z_]\w*)\s*(\(?)", rest):
        if word in OPERATORS or (call and word in FUNCTIONS):
            continue
        series.add(word)
    faults += sorted(series - set(KNOWN))
    allowed = {label for name in series & set(KNOWN) for label in KNOWN[name]}
    return faults + sorted(labels - allowed)


def traceql_faults(query: str) -> list[str]:
    """The names in a TraceQL query that no span has."""
    bare = re.sub(r'"[^"]*"', '""', query)
    keys = re.findall(r"\bspan\.([\w.]+)", bare)
    faults = [key for key in keys if key not in names.ATTRIBUTES]
    faults += re.findall(
        r"(?:\b(?!span\b)\w+|(?<!\w))\.[\w.]+", re.sub(r"\bspan\.[\w.]+", "", bare)
    )
    spans = {names.ROOT_SPAN, names.WEBHOOK_SPAN, names.SANDBOX_SPAN, *names.STAGE_SPANS.values()}
    return faults + [
        n for n in re.findall(r'(?<![\w.])name\s*=\s*"([^"]*)"', query) if n not in spans
    ]


def dashboard(name: str) -> Tree:
    path = GRAFANA / "dashboards" / f"{name}.json"
    return cast(Tree, json.loads(path.read_text(encoding="utf-8")))


def panels(name: str) -> list[Tree]:
    return cast(list[Tree], dashboard(name)["panels"])


def targets(name: str) -> list[Tree]:
    return [target for panel in panels(name) for target in panel.get("targets", [])]


def test_the_dashboard_files_are_the_listed_ones() -> None:
    assert sorted(p.stem for p in (GRAFANA / "dashboards").iterdir()) == list(DASHBOARDS)
    provider = yaml.safe_load(
        (GRAFANA / "provisioning" / "dashboards.yaml").read_text(encoding="utf-8")
    )
    assert provider["apiVersion"] == 1
    assert [p["options"]["path"] for p in provider["providers"]] == [
        "/otel-lgtm/grafana/conf/provisioning/dashboards/crossguard"
    ]


@pytest.mark.parametrize("name", DASHBOARDS)
def test_a_dashboard_has_a_fixed_id_and_chosen_data_sources(name: str) -> None:
    data = dashboard(name)
    assert data["uid"] == f"crossguard-{name}"
    assert data["id"] is None
    assert data["schemaVersion"] == 39
    variables = {v["name"]: v for v in data["templating"]["list"]}
    assert set(variables) == {"prometheus", "tempo"} | (
        {"run_id"} if name == "one-review" else set[str]()
    )
    for source in ("prometheus", "tempo"):
        assert variables[source]["type"] == "datasource"
        assert variables[source]["query"] == source
    assert all(not v["current"].get("value") for v in variables.values())
    assert len({panel["id"] for panel in data["panels"]}) == len(data["panels"])
    for panel in data["panels"]:
        if panel["type"] == "text":
            assert "targets" not in panel
            continue
        kind = panel["datasource"]["type"]
        assert panel["datasource"] == {"type": kind, "uid": f"${{{kind}}}"}
        assert panel["targets"]
        for target in panel["targets"]:
            assert target["datasource"] == panel["datasource"]
            assert ("expr" in target) == (kind == "prometheus")


@pytest.mark.parametrize("name", DASHBOARDS)
def test_every_name_in_a_query_is_exported(name: str) -> None:
    assert targets(name)
    for target in targets(name):
        if "expr" in target:
            assert promql_faults(target["expr"], target["legendFormat"]) == [], target["expr"]
        else:
            assert traceql_faults(target["query"]) == [], target["query"]


def test_p99_is_shown_only_from_200_measurements() -> None:
    condition = re.compile(
        r"histogram_quantile\(0\.99, sum by \(le, (\w+)\) "
        r"\(increase\((\w+)_bucket\[\$__range\]\)\)\)"
        r" and on \(\1\) sum by \(\1\) \(increase\(\2_count\[\$__range\]\)\) >= 200"
    )
    found = [
        target["expr"]
        for name in DASHBOARDS
        for target in targets(name)
        if re.search(r"0?\.99", target.get("expr", ""))
    ]
    assert found
    for query in found:
        assert condition.fullmatch(query), query


@pytest.mark.parametrize(
    ("name", "metric", "expected"),
    [
        ("a.b", names.Metric("counter", "{review}", ()), {"a_b_total"}),
        ("a.b", names.Metric("counter", "USD", ()), {"a_b_total", "a_b_USD_total"}),
        (
            "a.b_c",
            names.Metric("histogram", "s", ()),
            {"a_b_c_seconds_bucket", "a_b_c_seconds_sum", "a_b_c_seconds_count"},
        ),
        (
            "a.b",
            names.Metric("histogram", "{request}", ()),
            {"a_b_bucket", "a_b_sum", "a_b_count"},
        ),
    ],
)
def test_prometheus_spelling(name: str, metric: names.Metric, expected: set[str]) -> None:
    assert spellings(name, metric) == expected


@pytest.mark.parametrize(
    ("query", "fault"),
    [
        ("sum(increase(crossguard_reviewz_total[$__range]))", "crossguard_reviewz_total"),
        ("sum by (run_id) (crossguard_reviews_total)", "run_id"),
        ("sum by (crossguard_stage) (crossguard_reviews_total)", "crossguard_stage"),
        ('crossguard_reviews_total{crossguard_status="complete"}', "complete"),
        ('{__name__=~"harness_cost_usd_total|harness_cost_total"}', "harness_cost_total"),
        ("crossguard_review_duration_bucket", "crossguard_review_duration_bucket"),
    ],
)
def test_an_unknown_name_in_a_promql_query_is_refused(query: str, fault: str) -> None:
    assert promql_faults(query) == [fault]


@pytest.mark.parametrize(
    ("query", "fault"),
    [
        ("{ span.crossguard.tries > 1 }", "crossguard.tries"),
        ('{ .run_id = "x" }', ".run_id"),
        ('{ resource.host.name = "x" }', "resource.host.name"),
        ('{ name = "review" }', "review"),
    ],
)
def test_an_unknown_name_in_a_traceql_query_is_refused(query: str, fault: str) -> None:
    assert traceql_faults(query) == [fault]
