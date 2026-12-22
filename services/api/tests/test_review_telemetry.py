"""The in-process driver's spans and the webhook's, kept in memory. No collector."""

from __future__ import annotations

import json
import secrets
import threading
from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import pytest

from crossguard_api.app import AppDeps, create_app
from crossguard_api.config import ServiceConfig
from crossguard_api.github_port import Refusal, ReviewRefusedError
from crossguard_api.runner import AttemptRunner
from crossguard_api.signature import sign
from crossguard_api.state import AttemptStatus, MemoryStateStore
from crossguard_api.testclient import SyncClient
from crossguard_api.testing import FakeClock, FakeServiceGitHub
from crossguard_audit import LedgerAuditSink
from crossguard_contracts import AuditEventDraft, Surface
from crossguard_ops import names
from crossguard_ops.review import StageMarks
from crossguard_ops.telemetry import ReviewIds, root_span_id_of, trace_id_of
from crossguard_ops.testing import Recorded, recording_telemetry
from crossguard_pipeline import PullRequestRef, ServiceAllowlist
from crossguard_testkit.fixtures import PULL_REQUEST_OPENED

WAIT = 10.0
MARKER = "marker-20bb7e"
IN_ORDER = [names.STAGE_SPANS[stage] for stage in names.MARK_STAGES.values()]


@pytest.fixture
def seen() -> Recorded:
    return recording_telemetry()


@pytest.fixture
def runner(
    config: ServiceConfig,
    github: FakeServiceGitHub,
    state: MemoryStateStore,
    sink: LedgerAuditSink,
    clock: FakeClock,
    seen: Recorded,
) -> Iterator[AttemptRunner]:
    built = AttemptRunner(config, github, state, sink, clock=clock, telemetry=seen.telemetry)
    yield built
    built.shutdown(supersede_running=True)


def of(seen: Recorded, run_id: str) -> list[tuple[str, dict[str, Any]]]:
    """Name and attributes of a review's spans, in the order they ended."""
    found = [(span.name, dict(span.attributes or {})) for span in seen.spans()]
    return [(name, values) for name, values in found if values["run_id"] == run_id]


def test_stages_events_and_root_are_one_trace(
    runner: AttemptRunner, seen: Recorded, sink: LedgerAuditSink, pr: PullRequestRef
) -> None:
    first = runner.submit(pr)
    assert runner.wait(first, WAIT) is AttemptStatus.COMPLETED
    second = runner.submit(pr)  # on the same executor thread
    assert runner.wait(second, WAIT) is AttemptStatus.COMPLETED
    runner.shutdown(supersede_running=False)
    for run_id in (first, second):
        assert [name for name, _ in of(seen, run_id)] == [*IN_ORDER, names.ROOT_SPAN]
        for _, values in of(seen, run_id):
            assert (values["repo"], values["pr_number"]) == (pr.repo, pr.pr_number)
            assert values["commit_sha"] == pr.head_sha
        spans = {
            f"{span.context.span_id:016x}": span
            for span in seen.spans()
            if span.context and (span.attributes or {})["run_id"] == run_id
        }
        assert {f"{s.context.trace_id:032x}" for s in spans.values() if s.context} == {
            trace_id_of(run_id)
        }
        events = [json.loads(text) for text in sink.stored(run_id)]
        marks = {word: stage for word, stage in names.MARK_STAGES.items()}
        for event in events[:-1]:
            assert event["trace_id"] == trace_id_of(run_id)
            assert event["parent_span_id"] == root_span_id_of(run_id)
            expected = names.STAGE_SPANS[marks[event["body"]["stage"]]]
            assert spans[event["span_id"]].name == expected
        assert events[-1]["body"]["stage"] == "attempt"
        assert events[-1]["span_id"] == root_span_id_of(run_id)
    by_name = dict(of(seen, first))
    published = by_name[names.ROOT_SPAN]["harness.gate.conclusion"]
    assert published in names.CONCLUSIONS and published != names.NO_CONCLUSION
    assert by_name["gate"]["harness.gate.conclusion"] == published
    assert by_name["check_run"]["harness.gate.conclusion"] == published
    assert by_name[names.ROOT_SPAN]["crossguard.github.requests_complete"] is True
    assert seen.telemetry.problems == ()


def test_the_gate_ends_with_the_event_that_concludes_the_run(
    seen: Recorded, pr: PullRequestRef
) -> None:
    ids = ReviewIds(pr.run_id, pr.repo, pr.pr_number, pr.head_sha)
    marks = StageMarks(seen.telemetry, ids)

    def emitted(body: dict[str, Any]) -> str:
        draft = AuditEventDraft(
            ts=datetime.now(UTC),
            surface=Surface.DECISION,
            trace_id="t",
            span_id="s",
            run_id=pr.run_id,
            repo=pr.repo,
            component="test",
            body=body,
            chain_id=pr.run_id,
        )
        placed = marks.place(draft)
        marks.passed(draft)
        return placed.span_id

    for word in list(names.MARK_STAGES)[:-2]:
        emitted({"stage": word})
    one = emitted({"stage": "gate", "decision_record": {}})
    last = emitted(
        {"stage": "gate", "would_conclude": "failure", "published_conclusion": "neutral"}
    )
    after = emitted({"stage": "conclude_check_run"})
    assert one == last != after
    assert [span.name for span in seen.spans()] == IN_ORDER
    gate = dict(seen.spans()[-2].attributes or {})
    assert gate["crossguard.gate.would_conclude"] == "failure"
    assert gate["harness.gate.conclusion"] == "neutral"


def test_a_refused_pull_request_ends_the_prepare_span_as_refused(
    runner: AttemptRunner, seen: Recorded, github: FakeServiceGitHub, pr: PullRequestRef
) -> None:
    def refuse(method: str) -> None:
        if method == "compare":
            raise ReviewRefusedError(MARKER, Refusal.TOO_MANY_FILES)

    github.hook = refuse
    run_id = runner.submit(pr)
    assert runner.wait(run_id, WAIT) is AttemptStatus.FAILED
    (prepare, root) = of(seen, run_id)
    assert (prepare[0], prepare[1]["crossguard.outcome"]) == ("prepare", "refused")
    assert (root[0], root[1]["crossguard.status"]) == (names.ROOT_SPAN, "failed")
    assert MARKER not in seen.text()


def test_a_replaced_attempt_ends_its_open_span_as_superseded(
    runner: AttemptRunner, seen: Recorded, github: FakeServiceGitHub, pr: PullRequestRef
) -> None:
    entered, leave = threading.Event(), threading.Event()

    def hold(method: str) -> None:
        if method == "compare" and not entered.is_set():
            entered.set()
            leave.wait(WAIT)

    github.hook = hold
    first = runner.submit(pr)
    assert entered.wait(WAIT)
    other = replace(pr, head_sha="c" * 40)
    second = runner.submit(other)
    leave.set()
    assert runner.wait(first, WAIT) is AttemptStatus.SUPERSEDED
    runner.wait(second, WAIT)
    spans = of(seen, first)
    assert [name for name, _ in spans] == ["prepare", names.ROOT_SPAN]
    assert spans[0][1]["crossguard.outcome"] == "superseded"
    assert spans[1][1]["crossguard.status"] == "superseded"


# ---------------------------------------------------------------- the webhook

RUN_ID = f"pr:example-org/acme-ledger:12:{'a' * 40}:1"


def webhook_client(
    secret: bytes, telemetry: Recorded, submit: Callable[[object], str]
) -> SyncClient:
    return SyncClient(
        create_app(
            AppDeps(
                webhook_secret=secret,
                max_payload_bytes=65536,
                allowlist=ServiceAllowlist(
                    installation_ids=frozenset({9001}), repository_ids=frozenset({5001})
                ),
                state=MemoryStateStore(),
                submit=submit,
                telemetry=telemetry.telemetry,
            )
        )
    )


def counted(seen: Recorded) -> dict[tuple[object, object], object]:
    return {
        (labels["crossguard.event"], labels["crossguard.webhook.outcome"]): value
        for name, labels, value in seen.metrics()
        if name == names.WEBHOOKS
    }


def test_an_accepted_webhook_has_a_span_and_a_refused_one_only_a_count(seen: Recorded) -> None:
    secret = secrets.token_bytes(32)
    body = PULL_REQUEST_OPENED.read_bytes()
    client = webhook_client(secret, seen, lambda _trigger: RUN_ID)
    headers = {
        "X-Hub-Signature-256": sign(secret, body),
        "X-GitHub-Event": "pull_request",
        "X-GitHub-Delivery": "d-1",
    }
    wrong = {**headers, "X-Hub-Signature-256": sign(secrets.token_bytes(32), body)}
    assert client.post("/webhooks/github", content=body, headers=wrong).status_code == 401
    assert seen.spans() == []
    assert counted(seen) == {("unknown", "refused"): 1}
    assert client.post("/webhooks/github", content=body, headers=headers).status_code == 202
    assert client.post("/webhooks/github", content=body, headers=headers).status_code == 200
    (span,) = seen.spans()
    assert span.name == names.WEBHOOK_SPAN
    assert span.parent is not None
    assert f"{span.parent.span_id:016x}" == root_span_id_of(RUN_ID)
    assert (span.attributes or {})["run_id"] == RUN_ID
    assert counted(seen) == {
        ("unknown", "refused"): 1,
        ("pull_request", "accepted"): 1,
        ("pull_request", "duplicate"): 1,
    }


def test_a_submit_that_fails_is_counted_as_failed(seen: Recorded) -> None:
    def fail(_trigger: object) -> str:
        raise RuntimeError(MARKER)

    secret = secrets.token_bytes(32)
    body = PULL_REQUEST_OPENED.read_bytes()
    headers = {
        "X-Hub-Signature-256": sign(secret, body),
        "X-GitHub-Event": "pull_request",
        "X-GitHub-Delivery": "d-2",
    }
    client = webhook_client(secret, seen, fail)
    assert client.post("/webhooks/github", content=body, headers=headers).status_code == 503
    assert counted(seen) == {("pull_request", "failed"): 1}
    assert seen.spans() == []
    assert MARKER not in seen.text()
