"""The report and the two functions that read Temporal's answers, on data built by hand."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError
from temporalio.api.history.v1 import HistoryEvent
from temporalio.api.workflowservice.v1 import DescribeTaskQueueResponse

from crossguard_loadtest.report import (
    BacklogSample,
    Machine,
    Measurement,
    Outcomes,
    TemporalMeasurement,
    percentiles,
    render_markdown,
)
from crossguard_loadtest.temporal_stats import backlog_of, schedule_to_start


def measurement(**changes: Any) -> Measurement:
    values: dict[str, Any] = {
        "started_at": datetime(2026, 1, 2, tzinfo=UTC),
        "commit": "0123456",
        "n": 5,
        "arrival": "burst",
        "deadline": 60.0,
        "driver": "temporal",
        "machine": Machine(
            platform="invented", processors=4, memory_bytes=None, memory_available_bytes=None
        ),
        "workers": {"scan": 2},
        "stub_delay": 2.0,
        "model_calls": 3,
        "clock_difference": (0.0, 0.0),
        "outcomes": Outcomes(
            finished={"success": 1},
            without_result={"cancelled": 1},
            unfinished=("pr:a/b:1:c:1",),
            refused={"401 bad_signature": 1},
            unanswered=1,
        ),
        "window_seconds": 3.0,
        "answer_seconds": (1.0,),
        "check_run_seconds": (1.0,),
        "conclusion_seconds": (3.0,),
        "github_requests": 20,
        **changes,
    }
    return Measurement(**values)


def test_percentiles_by_nearest_rank_and_p99_only_from_200_values() -> None:
    values = [float(v) for v in range(1, 201)]
    found = percentiles(values[::-1])
    assert found is not None
    assert (found.count, found.p50, found.p95, found.p99, found.largest) == (
        200,
        100,
        190,
        198,
        200,
    )
    below = percentiles(values[:199])
    assert below is not None
    assert (below.p50, below.p95, below.p99) == (100, 190, None)
    only = percentiles([7.0])
    assert only is not None
    assert (only.p50, only.p95, only.largest) == (7.0, 7.0, 7.0)
    assert percentiles([]) is None


def test_outcomes_that_do_not_add_up_are_no_measurement() -> None:
    assert measurement().outcomes.total == 5
    with pytest.raises(ValidationError, match="add up"):
        measurement(n=6)
    with pytest.raises(ValidationError, match="one time"):
        measurement(conclusion_seconds=())


def test_the_report_says_what_was_measured_and_what_was_not() -> None:
    text = render_markdown(measurement(note="<b>x</b> | a\n# b"))
    for said in (
        "n = 5",
        "single machine, memory-bound",
        "by nearest rank",
        "not given, n is below 200",
        "`pr:a/b:1:c:1`",
        "Not every review finished",
        "No dependency file",
        "not measured, the driver was not Temporal",
    ):
        assert said in text, said
    assert "\n# b" not in text
    assert "<b>" not in text.replace("\\<", "")
    for absent in ("never called", "clocks differed", "gave up on"):
        assert absent not in text, absent
    text = render_markdown(
        measurement(model_calls=0, clock_difference=(0.0, -0.06), ended_by_service=1)
    )
    for said in ("never called", "clocks differed", "gave up on"):
        assert said in text, said


def test_the_temporal_part_says_how_much_is_missing() -> None:
    temporal = TemporalMeasurement(
        backlog={"scan": (BacklogSample(at=0, count=3, age=1.5),), "llm": ()},
        backlog_missed=4,
        schedule_to_start={"scan": (0.25,)},
        retried_left_out=2,
        histories_unread=1,
    )
    text = render_markdown(measurement(temporal=temporal))
    assert "| scan | 1 | 3 | 1.500 |" in text
    assert "| llm | 0 | not measured | not measured |" in text
    assert "4 questions brought no number" in text
    assert "2 activities that were tried again" in text
    assert "1 histories could not be read" in text
    again = Measurement.model_validate_json(measurement(temporal=temporal).model_dump_json())
    assert render_markdown(again) == text


def test_a_backlog_without_statistics_is_none_and_not_zero() -> None:
    reply = DescribeTaskQueueResponse()
    assert backlog_of(reply, 1.0) is None
    reply.stats.approximate_backlog_count = 7
    reply.stats.approximate_backlog_age.FromMilliseconds(1500)
    assert backlog_of(reply, 1.0) == BacklogSample(at=1.0, count=7, age=1.5)


def scheduled(event_id: int, seconds: int, queue: str) -> HistoryEvent:
    event = HistoryEvent(event_id=event_id)
    event.event_time.FromSeconds(seconds)
    event.activity_task_scheduled_event_attributes.task_queue.name = queue
    return event


def started(event_id: int, seconds: int, of: int, attempt: int) -> HistoryEvent:
    event = HistoryEvent(event_id=event_id)
    event.event_time.FromSeconds(seconds)
    event.activity_task_started_event_attributes.scheduled_event_id = of
    event.activity_task_started_event_attributes.attempt = attempt
    return event


def test_schedule_to_start_counts_first_tries_only() -> None:
    other = HistoryEvent(event_id=1)
    other.workflow_task_started_event_attributes.scheduled_event_id = 0
    waits, left_out = schedule_to_start(
        [
            other,
            scheduled(5, 1_700_000_000, "crossguard-scan"),
            started(6, 1_700_000_003, 5, 1),
            scheduled(8, 1_700_000_010, "crossguard-llm"),
            started(9, 1_700_000_099, 8, 2),
        ]
    )
    assert waits == [("scan", 3.0)]
    assert left_out == 1
