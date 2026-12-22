"""What one run measured, and the report about it.

A report says how many reviews it is about and how it was measured, and names every review that
did not finish. It is written to a directory the user names, never into a git work tree: a number
belongs to the machine and the moment it was measured on.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

P99_MINIMUM: Final = 200
CLOCK_LIMIT: Final = 0.05
"""Seconds; above it the report warns about the times that need both clocks."""

METHOD: Final = (
    "Signed pull_request webhooks went to the service's API over HTTP. The fake GitHub was the "
    "GitHub of the service and kept the Check Runs. A time starts at the sender's clock when "
    "the webhook was sent and ends at the fake's clock when the Check Run was created or first "
    "completed. A review counts as finished when its head got a completed Check Run, not "
    "cancelled and not timed out, within the deadline after its own webhook. Percentiles are "
    "by nearest rank."
)
FAKED: Final = (
    "GitHub: a fake in memory, without rate limits and without slow answers.",
    "The repositories: a few small Python files each. No dependency file, so osv-scanner had "
    "nothing to look up.",
    "With the Temporal driver, the model: a stub that waits and gives one fixed answer.",
)


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class BacklogSample(_Model):
    at: float
    """Seconds since the sampling began."""
    count: int
    age: float
    """Of the oldest waiting task, in seconds."""


class Machine(_Model):
    """As the measuring process sees it; in a container that is not the whole computer."""

    platform: str
    processors: int | None
    memory_bytes: int | None
    memory_available_bytes: int | None


class Outcomes(_Model):
    """Every delivery is in exactly one of these."""

    finished: dict[str, int]
    """By conclusion word."""
    without_result: dict[str, int]
    """Ended ``cancelled`` or ``timed_out``."""
    unfinished: tuple[str, ...]
    """Run ids: no completed Check Run within the deadline."""
    refused: dict[str, int]
    """Not accepted, by status and reason."""
    unanswered: int = 0
    """No answer to the webhook. Whether a review began is not known."""

    @property
    def total(self) -> int:
        return (
            sum(self.finished.values())
            + sum(self.without_result.values())
            + len(self.unfinished)
            + sum(self.refused.values())
            + self.unanswered
        )


class TemporalMeasurement(_Model):
    backlog: dict[str, tuple[BacklogSample, ...]]
    backlog_missed: int
    schedule_to_start: dict[str, tuple[float, ...]]
    retried_left_out: int
    histories_unread: int


class Measurement(_Model):
    schema_version: Literal["1"] = "1"
    started_at: datetime
    commit: str = Field(pattern=r"^[0-9a-f]{7,40}$")
    note: str = ""
    n: int = Field(ge=1)
    arrival: Literal["burst", "rate"]
    rate: float | None = None
    """Webhooks per second, for ``rate``."""
    deadline: float
    driver: Literal["inprocess", "temporal"]
    method: str = METHOD
    machine: Machine
    workers: dict[str, int]
    """As stated on the command line, not checked."""
    stub_delay: float | None
    """As stated on the command line, not checked."""
    model_calls: int
    clock_difference: tuple[float, float]
    """The fake's clock minus the sender's, before and after, in seconds."""
    outcomes: Outcomes
    ended_by_service: int = 0
    """Finished reviews whose Check Run says that the service itself gave up."""
    finished_by_other_attempt: int = 0
    window_seconds: float | None
    """From the first webhook to the last conclusion of a finished review."""
    answer_seconds: tuple[float, ...]
    check_run_seconds: tuple[float, ...]
    conclusion_seconds: tuple[float, ...]
    github_requests: int
    unknown_github_paths: int = 0
    temporal: TemporalMeasurement | None = None

    @model_validator(mode="after")
    def _every_delivery_is_accounted_for(self) -> Self:
        if self.outcomes.total != self.n:
            raise ValueError("the outcomes do not add up to n")
        if len(self.conclusion_seconds) != sum(self.outcomes.finished.values()):
            raise ValueError("there is not one time to conclusion for each finished review")
        return self


@dataclass(frozen=True)
class Percentiles:
    count: int
    p50: float
    p95: float
    largest: float
    p99: float | None
    """``None`` below ``P99_MINIMUM`` values."""


def percentiles(values: Sequence[float]) -> Percentiles | None:
    """By nearest rank; ``None`` without values."""
    if not values:
        return None
    ordered = sorted(values)
    count = len(ordered)

    def rank(percent: int) -> float:
        return ordered[(percent * count + 99) // 100 - 1]

    return Percentiles(
        count, rank(50), rank(95), ordered[-1], rank(99) if count >= P99_MINIMUM else None
    )


def _plain(text: str) -> str:
    """``text`` as one line that Markdown does not read as anything else."""
    one_line = " ".join(text.split())
    return "".join(f"\\{c}" if c in "\\`*_[]<>|#" else c for c in one_line)


def _row(name: str, values: Sequence[float]) -> str:
    found = percentiles(values)
    if found is None:
        return f"| {name} | 0 | - | - | - | - |"
    p99 = f"not given, n is below {P99_MINIMUM}" if found.p99 is None else f"{found.p99:.3f}"
    return (
        f"| {name} | {found.count} | {found.p50:.3f} | {found.p95:.3f} | {p99} "
        f"| {found.largest:.3f} |"
    )


def _size(size: int | None) -> str:
    return "not read" if size is None else f"{size / 10**9:.1f} GB"


def _warnings(m: Measurement) -> list[str]:
    found: list[str] = []
    if m.outcomes.unanswered or m.outcomes.unfinished or m.outcomes.without_result:
        found.append(
            "Not every review finished. The times to conclusion are those of the finished ones "
            "only, so they look better than the service was."
        )
    if m.ended_by_service:
        found.append(
            f"{m.ended_by_service} of the finished reviews ended because the service gave up on "
            "them, not with a result of the pipeline."
        )
    if m.finished_by_other_attempt:
        found.append(
            f"{m.finished_by_other_attempt} heads were finished by another attempt than the one "
            "their webhook started."
        )
    if m.model_calls == 0:
        found.append("The model stub was never called, so its delay had no effect on any time.")
    if max(map(abs, m.clock_difference)) > CLOCK_LIMIT:
        found.append(
            f"The two clocks differed by more than {CLOCK_LIMIT * 1000:.0f} ms: do not trust the "
            "times that need both."
        )
    if m.unknown_github_paths:
        found.append(
            f"The fake GitHub was asked {m.unknown_github_paths} times for something it does "
            "not have."
        )
    return found


def render_markdown(m: Measurement) -> str:
    arrival = "all at once, at most 16 open requests"
    if m.arrival == "rate":
        arrival = f"{m.rate} webhooks per second"
    workers = ", ".join(f"{k} {v}" for k, v in m.workers.items()) or "none: reviews ran in the API"
    delay = "no stub" if m.stub_delay is None else f"{m.stub_delay} s (as stated)"
    before, after = m.clock_difference
    lines = [
        f"# Load test, n = {m.n}",
        "",
        "One run on a single machine, memory-bound: sender, service, workers and database shared "
        "it. The numbers say nothing about another machine.",
        "",
        *(f"- **Note:** {warning}" for warning in _warnings(m)),
        "",
        "## What ran",
        "",
        f"- Started: {m.started_at.isoformat(timespec='seconds')}",
        f"- Commit: {m.commit} (as stated)",
        f"- Webhooks: {m.n}, {arrival}; deadline {m.deadline} s for each",
        f"- Driver: {m.driver}",
        f"- Workers: {workers}" + (" (as stated)" if m.workers else ""),
        f"- Delay of the model stub: {delay}; it was called {m.model_calls} times",
        f"- Machine, as the sender sees it: {_plain(m.machine.platform)}, "
        f"{m.machine.processors or 'unknown'} processors, "
        f"memory {_size(m.machine.memory_bytes)}, "
        f"{_size(m.machine.memory_available_bytes)} available to the sender at the start",
        f"- Clock of the fake GitHub minus the sender's: {before * 1000:.1f} ms before, "
        f"{after * 1000:.1f} ms after",
        *([f"- Remark: {_plain(m.note)}"] if m.note else []),
        "",
        "## Method",
        "",
        m.method,
        "",
        "Not real:",
        "",
        *(f"- {line}" for line in FAKED),
        "",
        "## Outcomes",
        "",
        "| Outcome | Webhooks |",
        "|---|---|",
        *(f"| finished: {_plain(k)} | {v} |" for k, v in sorted(m.outcomes.finished.items())),
        *(
            f"| ended without a result: {_plain(k)} | {v} |"
            for k, v in sorted(m.outcomes.without_result.items())
        ),
        f"| unfinished at the deadline | {len(m.outcomes.unfinished)} |",
        *(f"| refused: {_plain(k)} | {v} |" for k, v in sorted(m.outcomes.refused.items())),
        f"| no answer | {m.outcomes.unanswered} |",
        f"| all | {m.outcomes.total} |",
        "",
    ]
    if m.outcomes.unfinished:
        lines += ["Unfinished:", "", *(f"- `{r}`" for r in m.outcomes.unfinished), ""]
    done = sum(m.outcomes.finished.values())
    if m.window_seconds:
        lines += [
            f"Throughput: {done} finished reviews in {m.window_seconds:.3f} s, "
            f"{done / m.window_seconds * 60:.2f} a minute, from the first webhook to the last "
            "conclusion.",
            "",
        ]
    head = "| p50 | p95 | p99 | largest |"
    lines += [
        "## Times in seconds",
        "",
        f"| From the webhook to | n {head}",
        "|---|---|---|---|---|---|",
        _row("its answer", m.answer_seconds),
        _row("the Check Run", m.check_run_seconds),
        _row("the conclusion, finished reviews only", m.conclusion_seconds),
        "",
        f"The service sent {m.github_requests} requests to the fake GitHub.",
        "",
        "## Temporal",
        "",
    ]
    if m.temporal is None:
        lines += ["Backlog and schedule-to-start: not measured, the driver was not Temporal.", ""]
        return "\n".join(lines)
    lines += [
        "Backlog, asked once a second. The server calls its count approximate.",
        "",
        "| Queue | Samples | Largest backlog | Oldest task, s |",
        "|---|---|---|---|",
        *(
            f"| {_plain(queue)} | {len(samples)} | {max(s.count for s in samples)} "
            f"| {max(s.age for s in samples):.3f} |"
            if samples
            else f"| {_plain(queue)} | 0 | not measured | not measured |"
            for queue, samples in m.temporal.backlog.items()
        ),
        "",
        f"{m.temporal.backlog_missed} questions brought no number.",
        "",
        "Schedule-to-start of the activities that succeeded or failed at their first try, "
        "from the workflow histories.",
        "",
        f"| Queue | n {head}",
        "|---|---|---|---|---|---|",
        *(_row(_plain(q), v) for q, v in sorted(m.temporal.schedule_to_start.items())),
        "",
        f"Left out: {m.temporal.retried_left_out} activities that were tried again. "
        f"{m.temporal.histories_unread} histories could not be read.",
        "",
    ]
    return "\n".join(lines)


def output_problem(folder: Path) -> str | None:
    """Why a report must not go to ``folder``, or ``None``."""
    resolved = folder.resolve()
    if any((parent / ".git").exists() for parent in (resolved, *resolved.parents)):
        return "is inside a git work tree; measured numbers do not belong in the repository"
    return None


def write_measurement(m: Measurement, folder: Path) -> Path:
    path = folder / "measurement.json"
    path.write_text(m.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return path


def write_report(m: Measurement, folder: Path) -> Path:
    path = folder / "report.md"
    path.write_text(render_markdown(m), encoding="utf-8")
    return path
