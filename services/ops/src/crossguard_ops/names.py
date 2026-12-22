"""Every span name, attribute key, word and metric name that CrossGuard exports.

The collector's allowlist and the dashboards are written from this module. A key that is not
listed here is never exported. The word lists repeat those of the contracts and the pipeline; a
test compares them. Standard library only.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Literal

OTHER: Final = "other"
"""What a value becomes when it is not in its key's words or does not fit its key's pattern."""


@dataclass(frozen=True)
class Words:
    """One of these words. ``other`` is possible for every such key and need not be listed."""

    words: frozenset[str]


@dataclass(frozen=True)
class Pattern:
    """Text that matches in full. What does not match becomes ``fallback``, or is dropped."""

    name: str
    regex: str
    fallback: str | None


@dataclass(frozen=True)
class Plain:
    """A value of a plain type; one of another type is dropped."""

    name: Literal["count", "number", "flag"]


Kind = Words | Pattern | Plain

COUNT: Final = Plain("count")
NUMBER: Final = Plain("number")
FLAG: Final = Plain("flag")
ID: Final = Pattern("id", r"[!-~]{1,300}", None)
"""Printable ASCII without a space."""
MODEL: Final = Pattern("model", r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}", OTHER)
CLASS_NAME: Final = Pattern("class_name", r"[A-Za-z_][A-Za-z0-9_]{0,99}", OTHER)

_INT64: Final = 2**63


def clean(kind: Kind, value: object) -> str | int | float | bool | None:
    """``value`` as it may be exported under ``kind``; ``None`` when it may not be."""
    if isinstance(kind, Words):
        return str(value) if isinstance(value, str) and value in kind.words else OTHER
    if isinstance(kind, Pattern):
        if isinstance(value, str) and re.fullmatch(kind.regex, value) is not None:
            return str(value)
        return kind.fallback
    if kind.name == "flag":
        return value if isinstance(value, bool) else None
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    if kind.name == "count":
        return value if isinstance(value, int) and -_INT64 <= value < _INT64 else None
    number = float(value) if abs(value) < 1e300 else math.nan
    return number if math.isfinite(number) else None


def _words(*words: str) -> Words:
    return Words(frozenset(words))


# ---------------------------------------------------------------- spans

ROOT_SPAN: Final = "pr_review"
WEBHOOK_SPAN: Final = "webhook"
SANDBOX_SPAN: Final = "sandbox_run"
CHAT_PREFIX: Final = "chat "
SCAN_PREFIX: Final = "scan "

STAGES: Final[tuple[str, ...]] = (
    "prepare",
    "check_eligibility",
    "scan",
    "manifest_checks",
    "triage",
    "verify",
    "corroborate",
    "request_proof",
    "propose_patch",
    "verify_patch",
    "gate",
    "conclude",
    "abort",
    "finish",
)

STAGE_SPANS: Final[dict[str, str]] = {
    **{stage: stage for stage in STAGES},
    "verify": "invoke_agent verifier",
    "verify_patch": "patch_verify",
    "conclude": "check_run",
}
"""Stage word to span name."""

MARK_STAGES: Final[dict[str, str]] = {
    "create_check_run": "prepare",
    **{stage: stage for stage in STAGES if stage not in ("prepare", "conclude", "abort", "finish")},
    "conclude_check_run": "conclude",
}
"""The ``stage`` word of an audit event of the pipeline to the stage it closes."""

# ---------------------------------------------------------------- words

DRIVERS: Final = ("inprocess", "temporal")
QUEUES: Final = ("github", "scan", "llm", "sandbox", "none")
OUTCOMES: Final = ("completed", "superseded", "refused", "failed", "stopped")
EVENTS: Final = ("pull_request", "check_run", "issue_comment", "ping", "other", "unknown")
"""``unknown``: the delivery was refused before its event could be trusted."""
REVIEW_STATUSES: Final = ("completed", "superseded", "failed", "timed_out")
NO_CONCLUSION: Final = "none"
CONCLUSIONS: Final = ("success", "failure", "neutral", "action_required", NO_CONCLUSION)
SCANNERS: Final = ("gitleaks", "semgrep", "bandit", "osv-scanner")
LLM_PROVIDERS: Final = ("claude_subscription", "ollama", "anthropic_api")
LLM_PURPOSES: Final = ("verdict", "patch", "proof")
LLM_OUTCOMES: Final = (
    "completed",
    "usage_limit",
    "rate_limit",
    "timeout",
    "unavailable",
    "failed",
)
TRIGGERS: Final = (
    "new_sast_finding",
    "sensitive_path",
    "route_change",
    "auth_change",
    "serialization_change",
    "new_direct_dependency",
    "security_review_label",
)
RESOLUTIONS: Final = ("blocking", "needs_person", "advisory", "ok")
RESOLUTION_REASONS: Final = ("open", "suppressed_path", "dismissed", "waived", "approved")
WEBHOOK_OUTCOMES: Final = ("accepted", "duplicate", "ignored", "refused", "failed")
GITHUB_METHODS: Final = ("GET", "POST", "PATCH")
GITHUB_OUTCOMES: Final = ("2xx", "3xx", "4xx", "5xx", "transport")
OUTSIDE: Final = "outside"
"""The step of a GitHub request that no stage made."""

TARBALL_DOWNLOAD: Final = "tarball download"
GITHUB_ENDPOINTS: Final[tuple[str, ...]] = (
    "/app/installations/{id}/access_tokens",
    "/repos/{repo}",
    "/repos/{repo}/check-runs",
    "/repos/{repo}/check-runs/{id}",
    "/repos/{repo}/collaborators",
    "/repos/{repo}/commits/{sha}/check-runs",
    "/repos/{repo}/compare/{base}...{head}",
    "/repos/{repo}/contents/{path}",
    "/repos/{repo}/git/blobs/{sha}",
    "/repos/{repo}/git/ref/heads/{branch}",
    "/repos/{repo}/git/trees/{sha}",
    "/repos/{repo}/installation",
    "/repos/{repo}/issues/{n}/comments",
    "/repos/{repo}/pulls",
    "/repos/{repo}/pulls/{n}",
    "/repos/{repo}/tarball/{ref}",
    TARBALL_DOWNLOAD,
)
"""The endpoint templates of the GitHub client, and the target of the tarball redirect."""

# ---------------------------------------------------------------- attributes

RESOURCE_ATTRIBUTES: Final = ("service.name", "service.instance.id")
"""The instance id is random per process, so two workers never write the same time series."""

ID_ATTRIBUTES: Final = ("run_id", "repo", "pr_number", "commit_sha")
"""On every span."""

ATTRIBUTES: Final[Mapping[str, Kind]] = {
    "run_id": ID,
    "repo": ID,
    "pr_number": COUNT,
    "commit_sha": ID,
    # the root span
    "vcs.repository.name": ID,
    "vcs.change.id": ID,
    "vcs.ref.head.revision": ID,
    "crossguard.status": _words(*REVIEW_STATUSES),
    "crossguard.gate.shadow": FLAG,
    "crossguard.triggers.count": COUNT,
    "crossguard.analysis.obtained": FLAG,
    "crossguard.github.requests": COUNT,
    "crossguard.github.requests_complete": FLAG,
    # stages
    "crossguard.stage": _words(*STAGES),
    "crossguard.driver": _words(*DRIVERS),
    "crossguard.queue": _words(*QUEUES),
    "crossguard.try": COUNT,
    "crossguard.outcome": _words(*OUTCOMES),
    "error.type": CLASS_NAME,
    "harness.gate.conclusion": _words(*CONCLUSIONS),
    "crossguard.gate.would_conclude": _words(*CONCLUSIONS),
    "harness.findings.count": COUNT,
    "harness.findings.suppressed": COUNT,
    "harness.findings.escalated": COUNT,
    # the webhook
    "crossguard.event": _words(*EVENTS),
    # one scanner process
    "harness.scanner.name": _words(*SCANNERS),
    "crossguard.scan.exit_code": COUNT,
    "crossguard.scan.timed_out": FLAG,
    # one model call
    "gen_ai.operation.name": _words("chat"),
    "gen_ai.provider.name": _words("anthropic", "ollama"),
    "gen_ai.request.model": MODEL,
    "gen_ai.response.model": MODEL,
    "gen_ai.usage.input_tokens": COUNT,
    "gen_ai.usage.output_tokens": COUNT,
    "harness.cost.usd": NUMBER,
    "crossguard.llm.provider": _words(*LLM_PROVIDERS),
    "crossguard.llm.purpose": _words(*LLM_PURPOSES),
    "crossguard.llm.outcome": _words(*LLM_OUTCOMES),
    # one run of the patch sandbox
    "harness.sandbox.exit_code": COUNT,
    "harness.tests.passed": FLAG,
    "crossguard.sandbox.patch_applied": FLAG,
}
"""Every key a span may carry."""

METRIC_ATTRIBUTES: Final[Mapping[str, Kind]] = {
    # whether the stored record of a completed review names at least one trigger
    "escalated": _words("yes", "no"),
    "crossguard.trigger": _words(*TRIGGERS),
    "crossguard.resolution": _words(*RESOLUTIONS),
    "crossguard.resolution_reason": _words(*RESOLUTION_REASONS),
    "crossguard.webhook.outcome": _words(*WEBHOOK_OUTCOMES),
    "http.request.method": _words(*GITHUB_METHODS),
    "crossguard.github.endpoint": _words(*GITHUB_ENDPOINTS),
    "crossguard.github.outcome": _words(*GITHUB_OUTCOMES),
    "crossguard.step": _words(*STAGES, OUTSIDE),
    "gen_ai.token.type": _words("input", "output"),
}
"""Keys that only metrics carry."""

# ---------------------------------------------------------------- metrics


@dataclass(frozen=True)
class Metric:
    kind: Literal["counter", "histogram"]
    unit: str
    attributes: tuple[str, ...]
    bounds: tuple[float, ...] = ()


STAGE_DURATION: Final = "crossguard.stage.duration"
REVIEW_DURATION: Final = "crossguard.review.duration"
REVIEWS: Final = "crossguard.reviews"
REVIEW_ESCALATIONS: Final = "crossguard.review.escalations"
REVIEW_RESOLUTIONS: Final = "crossguard.review.resolutions"
WEBHOOKS: Final = "crossguard.webhooks"
GITHUB_REQUESTS: Final = "crossguard.github.requests"
REVIEW_GITHUB_REQUESTS: Final = "crossguard.review.github_requests"
TOKEN_USAGE: Final = "gen_ai.client.token.usage"
OPERATION_DURATION: Final = "gen_ai.client.operation.duration"
COST: Final = "harness.cost.usd"

METRICS: Final[Mapping[str, Metric]] = {
    STAGE_DURATION: Metric(
        "histogram",
        "s",
        ("crossguard.stage", "crossguard.queue", "crossguard.outcome", "crossguard.driver"),
        (0.1, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600, 900),
    ),
    REVIEW_DURATION: Metric(
        "histogram", "s", ("crossguard.status",), (5, 10, 30, 60, 120, 300, 600, 900, 1200)
    ),
    REVIEWS: Metric(
        "counter",
        "{review}",
        ("crossguard.status", "harness.gate.conclusion", "repo", "escalated"),
    ),
    REVIEW_ESCALATIONS: Metric("counter", "{trigger}", ("crossguard.trigger",)),
    REVIEW_RESOLUTIONS: Metric(
        "counter", "{finding}", ("crossguard.resolution", "crossguard.resolution_reason")
    ),
    WEBHOOKS: Metric("counter", "{delivery}", ("crossguard.event", "crossguard.webhook.outcome")),
    GITHUB_REQUESTS: Metric(
        "counter",
        "{request}",
        (
            "http.request.method",
            "crossguard.github.endpoint",
            "crossguard.github.outcome",
            "crossguard.step",
        ),
    ),
    REVIEW_GITHUB_REQUESTS: Metric(
        "histogram", "{request}", (), (5, 10, 20, 40, 80, 150, 300, 400, 600, 900, 1200)
    ),
    TOKEN_USAGE: Metric(
        "histogram",
        "{token}",
        (
            "gen_ai.operation.name",
            "gen_ai.provider.name",
            "gen_ai.request.model",
            "gen_ai.token.type",
        ),
        tuple(4**power for power in range(14)),
    ),
    OPERATION_DURATION: Metric(
        "histogram",
        "s",
        (
            "gen_ai.operation.name",
            "gen_ai.provider.name",
            "gen_ai.request.model",
            "crossguard.llm.outcome",
        ),
        (0.1, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600),
    ),
    COST: Metric(
        "counter",
        "{USD}",
        ("gen_ai.provider.name", "gen_ai.request.model", "crossguard.llm.purpose"),
    ),
}
"""No metric carries a run id, a pull request number or a commit: each value of those would be a
time series of its own."""
