"""One review by hand through the activities: its spans, its audit events, a broken telemetry.

No Temporal server and no collector: spans are kept in memory.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from temporalio.exceptions import ApplicationError

from crossguard_api.state import AttemptStatus
from crossguard_contracts import RunRecord
from crossguard_ops import names
from crossguard_ops.telemetry import (
    ReviewIds,
    Telemetry,
    build_telemetry,
    root_span_id_of,
    trace_id_of,
)
from crossguard_ops.testing import Recorded, recording_telemetry
from crossguard_worker.config import WorkerConfig, build_queue_deps
from crossguard_worker.messages import REVIEW_ORDER, StageCall, StageResult
from crossguard_worker.refs import MemoryContentStore
from crossguard_worker.submitter import LoopThread, TemporalSubmitter
from crossguard_worker.testing import (
    FakeWorkflowClient,
    SeededReview,
    call_stage,
    run_by_hand,
    seeded_review,
)

MARKER = "marker-5fe2d0"


def attributes(seen: Recorded) -> list[dict[str, Any]]:
    return [dict(span.attributes or {}) for span in seen.spans()]


def outcomes(seen: Recorded) -> list[tuple[str, object]]:
    return [(span.name, (span.attributes or {}).get("crossguard.outcome")) for span in seen.spans()]


def test_a_review_is_one_trace_and_its_audit_events_name_its_spans(tmp_path: Path) -> None:
    seen = recording_telemetry()
    seeded = seeded_review(tmp_path, marker=MARKER, telemetry=seen.telemetry)
    messages = run_by_hand(seeded)
    assert seeded.github.in_progress == []
    run_id = seeded.run_id
    root_id = root_span_id_of(run_id)

    spans = {f"{span.context.span_id:016x}": span for span in seen.spans() if span.context}
    assert len(spans) == len(seen.spans())
    for span in spans.values():
        values = dict(span.attributes or {})
        assert [values.get(key) for key in names.ID_ATTRIBUTES] == [
            run_id,
            seeded.pr.repo,
            seeded.pr.pr_number,
            seeded.pr.head_sha,
        ]
        assert span.context is not None
        assert f"{span.context.trace_id:032x}" == trace_id_of(run_id)
    stage_spans = [names.STAGE_SPANS[stage] for stage in (*REVIEW_ORDER, "finish")]
    under_root = [span.name for span in spans.values() if span.parent and span.name in stage_spans]
    assert sorted(under_root) == sorted(stage_spans)
    for span in spans.values():
        if span.name in stage_spans:
            assert span.parent is not None and f"{span.parent.span_id:016x}" == root_id
    roots = [span for span in spans.values() if span.name == names.ROOT_SPAN]
    assert len(roots) == 1 and roots[0].parent is None
    assert (roots[0].attributes or {})["crossguard.status"] == "completed"

    events = [json.loads(text) for text in seeded.sink.stored(run_id)]
    assert len(events) > len(REVIEW_ORDER)
    for event in events:
        assert event["trace_id"] == trace_id_of(run_id)
        assert event["span_id"] in spans
        assert event["parent_span_id"] == root_id
    gate = [event for event in events if event["body"]["stage"] == "gate"]
    assert {spans[event["span_id"]].name for event in gate} == {"gate"}
    record = seeded.state.run_record(run_id)
    assert record is not None
    published = RunRecord.model_validate_json(record).published_conclusion.value
    concluded = {
        name: values.get("harness.gate.conclusion")
        for name, values in zip([s.name for s in seen.spans()], attributes(seen), strict=True)
    }
    assert concluded["gate"] == concluded["check_run"] == concluded["pr_review"] == published
    assert seen.telemetry.problems == ()
    assert MARKER not in seen.text()

    closing = messages[-2]
    assert isinstance(closing, StageResult)
    seeded.activities["github"].finish(closing)
    assert [span.name for span in seen.spans()].count(names.ROOT_SPAN) == 1


def test_a_superseded_stage_says_so(tmp_path: Path) -> None:
    seen = recording_telemetry()
    seeded = seeded_review(tmp_path, marker=MARKER, telemetry=seen.telemetry)
    seeded.state.end_attempt(seeded.run_id, AttemptStatus.SUPERSEDED)
    call_stage(seeded, "prepare", {"trigger": seeded.trigger_ref})
    assert outcomes(seen) == [("prepare", "superseded")]


def test_a_failed_stage_exports_the_class_name_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = recording_telemetry()
    seeded = seeded_review(tmp_path, marker=MARKER, telemetry=seen.telemetry)

    def fail(*_: object, **__: object) -> int:
        raise LookupError(MARKER)

    monkeypatch.setattr(seeded.github, "create_check_run", fail)
    with pytest.raises(ApplicationError):
        call_stage(seeded, "prepare", {"trigger": seeded.trigger_ref})
    assert outcomes(seen) == [("prepare", "failed")]
    assert attributes(seen)[0]["error.type"] == "LookupError"
    assert MARKER not in seen.text()
    assert "LookupError" in seen.text()


class _Broken:
    """Stands for a tracer or an instrument: whatever is called raises."""

    def __getattr__(self, name: str) -> Any:
        def fail(*_: object, **__: object) -> None:
            raise RuntimeError(name)

        return fail


def broken_telemetry() -> Telemetry:
    telemetry = build_telemetry("test", None)
    setattr(telemetry, "_tracer", _Broken())  # noqa: B010
    for group in ("_counters", "_histograms"):
        table: dict[str, object] = getattr(telemetry, group)
        table.update({name: _Broken() for name in table})
    return telemetry


def results(seeded: SeededReview) -> tuple[object, ...]:
    messages = run_by_hand(seeded)
    record = seeded.state.run_record(seeded.run_id)
    assert record is not None
    stored = RunRecord.model_validate_json(record)
    return (
        [(m.stage, m.status) for m in messages if isinstance(m, StageResult)],
        [len(m.refs) for m in messages if isinstance(m, StageCall)],
        [(run.status, run.conclusion, run.summary) for run in seeded.github.check_run_list],
        stored.would_conclude,
        stored.published_conclusion,
        [finding.kind for finding in stored.findings],
        [json.loads(text)["body"] for text in seeded.sink.stored(seeded.run_id)],
    )


def test_a_telemetry_that_always_raises_changes_nothing(tmp_path: Path) -> None:
    telemetry = broken_telemetry()
    with_fault = results(seeded_review(tmp_path / "a", marker=MARKER, telemetry=telemetry))
    assert with_fault == results(seeded_review(tmp_path / "b", marker=MARKER))
    assert "RuntimeError" in telemetry.problems  # control: the fault was met


def test_the_submitter_writes_the_root_of_an_attempt_that_it_ends(tmp_path: Path) -> None:
    seen = recording_telemetry()
    seeded = seeded_review(tmp_path, marker=MARKER, telemetry=seen.telemetry)
    loop = LoopThread()
    client = FakeWorkflowClient()
    submitter = TemporalSubmitter(
        client,
        seeded.github,
        seeded.state,
        MemoryContentStore({}),
        loop=loop,
        telemetry=seen.telemetry,
    )
    try:
        second = submitter.submit(seeded.pr)
        client.fail_start = True
        with pytest.raises(ConnectionError):
            submitter.submit(seeded.pr)
    finally:
        loop.stop()
    third = f"{second[:-1]}3"
    roots = {values["run_id"]: values for values in attributes(seen)}
    assert {key: values["crossguard.status"] for key, values in roots.items()} == {
        seeded.run_id: "superseded",
        second: "superseded",
        third: "failed",
    }
    # their workflows may still send requests, so no count is final
    assert not any(v["crossguard.github.requests_complete"] for v in roots.values())
    assert names.REVIEW_GITHUB_REQUESTS not in [name for name, _, _ in seen.metrics()]


def test_the_requests_of_a_review_are_counted_in_its_steps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = recording_telemetry()
    seeded = seeded_review(tmp_path, marker=MARKER, telemetry=seen.telemetry)
    inner = seeded.github.default_branch

    def counted(repo: str) -> str:
        seen.telemetry.github_request("GET", "/repos/{repo}", "2xx")
        return inner(repo)

    monkeypatch.setattr(seeded.github, "default_branch", counted)
    seen.telemetry.review_begun(seeded.run_id)
    run_by_hand(seeded)
    seen.telemetry.github_request("GET", "/repos/{repo}", "2xx")
    root = next(values for values in attributes(seen) if "crossguard.status" in values)
    requests = root["crossguard.github.requests"]
    assert requests > 0 and root["crossguard.github.requests_complete"] is True
    steps = {
        labels["crossguard.step"]: value
        for name, labels, value in seen.metrics()
        if name == names.GITHUB_REQUESTS
    }
    assert steps == {"prepare": requests, "outside": 1}


def test_a_review_with_a_dead_collector_ends_as_one_without(tmp_path: Path) -> None:
    telemetry = build_telemetry("test", "http://127.0.0.1:1")
    exported = results(seeded_review(tmp_path / "a", marker=MARKER, telemetry=telemetry))
    assert exported == results(seeded_review(tmp_path / "b", marker=MARKER))
    telemetry.shutdown()


def test_the_launcher_client_of_the_sandbox_queue_sends_the_open_span(tmp_path: Path) -> None:
    token = tmp_path / "token"
    token.write_text("t" * 48, encoding="utf-8")
    seen = recording_telemetry()
    config = WorkerConfig(
        queues=("sandbox",),
        checkouts_root=tmp_path,
        state_db=tmp_path / "state.db",
        audit_db=tmp_path / "audit.db",
        sandbox_launcher_url="http://127.0.0.1:1",
        sandbox_token_file=token,
    )
    deps = build_queue_deps(config, "sandbox", telemetry=seen.telemetry)
    asked: Any = getattr(deps.sandbox_port(), "_traceparent")  # noqa: B009
    assert asked() is None
    ids = ReviewIds.from_run_id(f"pr:example-org/acme-ledger:12:{'a' * 40}:1")
    with seen.telemetry.child(ids, names.SANDBOX_SPAN) as span:
        assert asked() == f"00-{span.ref.trace_id}-{span.ref.span_id}-01"
