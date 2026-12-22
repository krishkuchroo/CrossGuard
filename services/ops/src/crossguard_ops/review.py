"""What a review's telemetry says beyond its stages: the root span and the review metrics."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol

from crossguard_contracts import GateMode, RunRecord
from crossguard_pipeline import GateResult, ScanResult, TriageResult

from . import names
from .telemetry import ReviewIds, Telemetry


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
