"""What a review's telemetry says beyond single spans: the root span, the review metrics, the
stages of the in-process driver, which are read off its audit events, and the wrappers of the
scanner runner and the patch sandbox."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import PurePath
from typing import Protocol

from crossguard_contracts import AuditEventDraft, GateMode, RunRecord
from crossguard_pipeline import (
    STAGE_ORDER,
    GateResult,
    PatchSandboxPort,
    PatchSandboxRequest,
    PatchSandboxResult,
    RunResult,
    ScanResult,
    ToolCall,
    ToolRunner,
    TriageResult,
)

from . import names
from .telemetry import ReviewIds, SpanHandle, Telemetry


class AttemptStore(Protocol):
    """What ``review_ended`` reads; every ``StateStore`` satisfies it."""

    def begun_at(self, run_id: str) -> datetime | None: ...

    def run_record(self, run_id: str) -> str | None: ...


def describe(value: object) -> dict[str, int | str]:
    """The counts and words of a stage's result that go on its span; no text of a finding."""
    if isinstance(value, ScanResult):
        return {"harness.findings.count": len(value.findings)}
    if isinstance(value, TriageResult):
        return {
            "harness.findings.count": len(value.findings),
            "harness.findings.suppressed": len(value.suppressed_by_path),
            "harness.findings.escalated": len(value.escalated_finding_ids),
        }
    if isinstance(value, GateResult):
        return {
            "harness.gate.conclusion": value.published_conclusion.value,
            "crossguard.gate.would_conclude": value.would_conclude.value,
        }
    return {}


@dataclass(frozen=True)
class _Facts:
    """What the stored record of a completed review says."""

    attributes: Mapping[str, object] = field(default_factory=dict[str, object])
    triggers: Mapping[str, int] = field(default_factory=dict[str, int])
    resolutions: Mapping[tuple[str, str], int] = field(default_factory=dict[tuple[str, str], int])


def _facts(store: AttemptStore, run_id: str) -> _Facts:
    stored = store.run_record(run_id)
    if stored is None:
        return _Facts()
    record = RunRecord.model_validate_json(stored)
    return _Facts(
        attributes={
            "harness.gate.conclusion": record.published_conclusion.value,
            "crossguard.gate.would_conclude": record.would_conclude.value,
            "crossguard.gate.shadow": record.gate_mode is GateMode.SHADOW,
            "harness.findings.count": len(record.findings),
            "crossguard.triggers.count": len(record.triggers_fired),
            "crossguard.analysis.obtained": record.analysis_obtained,
        },
        triggers=Counter(trigger.value for trigger in record.triggers_fired),
        resolutions=Counter(
            (finding.resolution.value, finding.resolution_reason.value)
            for finding in record.findings
            if finding.resolution is not None and finding.resolution_reason is not None
        ),
    )


def review_ended(
    telemetry: Telemetry,
    store: AttemptStore,
    run_id: str,
    status: str,
    *,
    requests_final: bool,
) -> None:
    """Write the root span and the review's metrics.

    Called by the one caller for which ``end_attempt`` answered ``True``. ``requests_final`` is
    false when requests of this review may still follow. Only a ``completed`` review is described
    from its record: a record can be stored for a review that failed afterwards. Never raises
    because of the store or the telemetry.
    """

    def work() -> None:
        ids = ReviewIds.from_run_id(run_id)
        tally = telemetry.take_tally(run_id)
        begun = telemetry.guarded(lambda: store.begun_at(run_id), None)
        facts = _Facts()
        if status == "completed":
            facts = telemetry.guarded(lambda: _facts(store, run_id), facts)
        if ids is None:
            return
        complete = tally.complete and requests_final
        attributes: dict[str, object] = {
            "harness.gate.conclusion": names.NO_CONCLUSION,
            **facts.attributes,
            "vcs.repository.name": ids.repo,
            "vcs.change.id": str(ids.pr_number),
            "vcs.ref.head.revision": ids.commit_sha,
            "crossguard.status": status,
            "crossguard.github.requests": tally.requests,
            "crossguard.github.requests_complete": complete,
        }
        if begun is not None:
            telemetry.write_root(ids, started=begun, attributes=attributes)
            telemetry.record(
                names.REVIEW_DURATION,
                max(0.0, (datetime.now(UTC) - begun).total_seconds()),
                {"crossguard.status": status},
            )
        telemetry.add(
            names.REVIEWS,
            1,
            {
                "crossguard.status": status,
                "harness.gate.conclusion": attributes["harness.gate.conclusion"],
                "repo": ids.repo,
                "escalated": "yes" if facts.triggers else "no",
            },
        )
        for trigger, count in facts.triggers.items():
            telemetry.add(names.REVIEW_ESCALATIONS, count, {"crossguard.trigger": trigger})
        for (resolution, reason), count in facts.resolutions.items():
            telemetry.add(
                names.REVIEW_RESOLUTIONS,
                count,
                {"crossguard.resolution": resolution, "crossguard.resolution_reason": reason},
            )
        if complete:
            telemetry.record(names.REVIEW_GITHUB_REQUESTS, tally.requests, {})

    telemetry.guarded(work, None)


_ORDER = tuple(names.MARK_STAGES[mark] for mark in STAGE_ORDER)


class StageMarks:
    """The stage spans of the in-process driver.

    ``run_review`` is one call, but it emits an audit event at the end of every stage. The first
    stage's span opens when this is built; each such event ends the open span and opens the next.
    The gate emits several, and the one that names the published conclusion is its end.
    Built, used and closed in one thread.
    """

    def __init__(self, telemetry: Telemetry, ids: ReviewIds) -> None:
        self._telemetry = telemetry
        self._ids = ids
        self._published: object = None
        self._open: SpanHandle | None = self._start(_ORDER[0])

    def _start(self, stage: str) -> SpanHandle:
        handle = self._telemetry.open_stage(self._ids, stage, driver="inprocess")
        if stage == "conclude" and self._published is not None:
            handle.set("harness.gate.conclusion", self._published)
        return handle

    def place(self, draft: AuditEventDraft) -> AuditEventDraft:
        """``draft`` with the ids of the open span; ``draft`` itself when anything goes wrong."""

        def work() -> AuditEventDraft:
            place = self._telemetry.place(self._ids)
            return draft.model_copy(
                update={
                    "trace_id": place.trace_id,
                    "span_id": place.span_id,
                    "parent_span_id": place.parent_span_id,
                }
            )

        return self._telemetry.guarded(work, draft)

    def passed(self, draft: AuditEventDraft) -> None:
        """The event was stored: end its stage and open the next one."""

        def work() -> None:
            stage = names.MARK_STAGES.get(str(draft.body.get("stage")))
            handle = self._open
            if stage is None or handle is None:
                return
            if stage == "gate" and "published_conclusion" not in draft.body:
                return  # the gate also emits one event per finding; its last one concludes the run
            if handle.stage != stage:
                self._telemetry.rename_stage(handle, stage)
            if stage == "gate":
                self._published = draft.body.get("published_conclusion")
                handle.set("harness.gate.conclusion", self._published)
                handle.set("crossguard.gate.would_conclude", draft.body.get("would_conclude"))
            self.close()
            following = _ORDER[_ORDER.index(stage) + 1 :]
            if following:
                self._open = self._start(following[0])

        self._telemetry.guarded(work, None)

    def fail(self, outcome: str, error_type: str) -> None:
        """The review stopped in the open stage. Being superseded or refused is no error."""
        if self._open is None:
            return
        if outcome in ("superseded", "refused"):
            self._open.outcome(outcome)
        else:
            self._open.failed(outcome, error_type)

    def close(self) -> None:
        """End the open span, if any. The thread is used again, so this must be called."""
        handle, self._open = self._open, None
        if handle is not None:
            self._telemetry.close(handle)


class TracedRunner:
    """A ``ToolRunner`` with one span per tool process. The call and the result pass unchanged.

    Built inside the stage, whose span becomes the parent: the pipeline calls this from the
    threads of its own pool, and those do not know the current span.
    """

    def __init__(self, inner: ToolRunner, telemetry: Telemetry, ids: ReviewIds | None) -> None:
        self._inner = inner
        self._telemetry = telemetry
        self._ids = ids
        current = telemetry.current()
        self._parent = current.ref.span_id if current is not None and current.recorded else None

    def __call__(self, call: ToolCall, /) -> RunResult:
        telemetry = self._telemetry
        tool = telemetry.guarded(lambda: PurePath(call.argv[0]).name, names.OTHER)
        with telemetry.child(
            self._ids, f"{names.SCAN_PREFIX}{tool}", parent_span_id=self._parent
        ) as span:
            span.set("harness.scanner.name", tool)
            result = self._inner(call)
            telemetry.guarded(lambda: self._ended(span, result), None)
            return result

    @staticmethod
    def _ended(span: SpanHandle, result: RunResult) -> None:
        span.set("crossguard.scan.timed_out", result.timed_out)
        if result.exit_code is not None:
            span.set("crossguard.scan.exit_code", result.exit_code)
        if result.timed_out:
            span.failed("stopped", "TimeoutExpired")
        elif result.not_found:
            span.failed("failed", "FileNotFoundError")


class TracedSandbox:
    """A ``PatchSandboxPort`` with one span per run. Nothing that passes through it changes."""

    def __init__(
        self, inner: PatchSandboxPort, telemetry: Telemetry, ids: ReviewIds | None = None
    ) -> None:
        self._inner = inner
        self._telemetry = telemetry
        self._ids = ids

    def run(self, request: PatchSandboxRequest) -> PatchSandboxResult:
        telemetry = self._telemetry
        with telemetry.child(self._ids, names.SANDBOX_SPAN):
            result = self._inner.run(request)
            telemetry.guarded(
                lambda: telemetry.annotate(
                    {
                        "harness.sandbox.exit_code": result.exit_code,
                        "harness.tests.passed": result.default_branch_tests_passed,
                        "crossguard.sandbox.patch_applied": result.patch_applied,
                    }
                ),
                None,
            )
            return result
