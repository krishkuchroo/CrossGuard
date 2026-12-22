"""Spans and metrics in memory. Nothing here reaches a collector."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

import pytest

from crossguard_ops import names
from crossguard_ops.telemetry import ReviewIds, root_span_id_of, trace_id_of
from crossguard_ops.testing import recording_telemetry

SHA = "a" * 40
RUN_ID = f"pr:example-org/acme-ledger:12:{SHA}:1"
IDS = ReviewIds(RUN_ID, "example-org/acme-ledger", 12, SHA)
MARKER = "marker-91c0de"


def test_the_ids_of_a_run_id() -> None:
    assert ReviewIds.from_run_id(RUN_ID) == IDS
    assert ReviewIds.from_run_id("pr:example-org/acme-ledger:12:abc:1") is None
    assert trace_id_of(RUN_ID) == hashlib.sha256(RUN_ID.encode()).hexdigest()[:32]
    expected = hashlib.sha256(f"pr_review:{RUN_ID}".encode()).hexdigest()[:16]
    assert root_span_id_of(RUN_ID) == expected


def test_stage_child_and_root_are_one_trace() -> None:
    seen = recording_telemetry()
    telemetry = seen.telemetry
    with telemetry.stage(IDS, "verify", driver="temporal", queue="llm", attempt=2) as stage:
        with telemetry.child(IDS, "sandbox_run") as child:
            assert telemetry.current() is child
            header = f"00-{child.ref.trace_id}-{child.ref.span_id}-01"
            assert telemetry.traceparent() == header
        assert telemetry.place(IDS) == stage.ref
    assert telemetry.current() is None
    assert telemetry.traceparent() is None
    started = datetime.now(UTC) - timedelta(seconds=30)
    telemetry.write_root(IDS, started=started, attributes={"crossguard.status": "completed"})
    spans = {span.name: span for span in seen.spans()}
    assert set(spans) == {"invoke_agent verifier", "sandbox_run", "pr_review"}
    for span in spans.values():
        assert span.context is not None
        assert f"{span.context.trace_id:032x}" == trace_id_of(RUN_ID)
        assert {key: (span.attributes or {})[key] for key in names.ID_ATTRIBUTES} == {
            "run_id": RUN_ID,
            "repo": IDS.repo,
            "pr_number": 12,
            "commit_sha": SHA,
        }
    root, verify, sandbox = (
        spans[name] for name in ("pr_review", "invoke_agent verifier", "sandbox_run")
    )
    assert root.context is not None and verify.context is not None
    assert root.parent is None
    assert f"{root.context.span_id:016x}" == root_span_id_of(RUN_ID)
    assert verify.parent is not None and verify.parent.span_id == root.context.span_id
    assert sandbox.parent is not None and sandbox.parent.span_id == verify.context.span_id
    assert (verify.attributes or {})["crossguard.try"] == 2
    assert telemetry.problems == ()


def test_a_failure_is_its_class_name_and_the_same_exception() -> None:
    seen = recording_telemetry()
    error = ValueError(MARKER)
    with (
        pytest.raises(ValueError) as caught,
        seen.telemetry.stage(IDS, "scan", driver="temporal"),
    ):
        raise error
    assert caught.value is error
    (span,) = seen.spans()
    assert (span.attributes or {})["error.type"] == "ValueError"
    assert (span.attributes or {})["crossguard.outcome"] == "failed"
    assert MARKER not in seen.text()
    assert "ValueError" in seen.text()  # control: what is allowed is there


def test_an_unlisted_key_and_free_text_are_not_exported() -> None:
    seen = recording_telemetry()
    with seen.telemetry.stage(IDS, "gate", driver="temporal") as span:
        span.set("prompt", MARKER)
        span.set("harness.gate.conclusion", MARKER)
    seen.telemetry.add(names.REVIEWS, 1, {"run_id": MARKER, "crossguard.status": MARKER})
    with seen.telemetry.child(IDS, f"chat {MARKER} and more"):
        pass
    assert MARKER not in seen.text()
    assert "chat other" in seen.text()
    assert seen.telemetry.problems == ("UnlistedAttribute", "UnlistedAttribute")


def test_without_ids_there_is_a_metric_and_no_span() -> None:
    seen = recording_telemetry()
    with seen.telemetry.stage(None, "scan", driver="temporal", queue="scan"):
        pass
    assert seen.spans() == []
    assert [name for name, _, _ in seen.metrics()] == [names.STAGE_DURATION]


class CancelledError(Exception):
    """Has the name of the Temporal SDK's stop signal."""


def test_only_the_stop_signal_passes_the_guard() -> None:
    telemetry = recording_telemetry().telemetry

    def fail(error: Exception) -> None:
        raise error

    telemetry.guarded(lambda: fail(RuntimeError(MARKER)), None)
    assert telemetry.problems == ("RuntimeError",)
    with pytest.raises(CancelledError):
        telemetry.guarded(lambda: fail(CancelledError()), None)
