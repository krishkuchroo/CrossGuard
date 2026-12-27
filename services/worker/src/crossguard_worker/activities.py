"""The activities: one thin method per pipeline stage, callable without Temporal.

Each method loads its inputs from the content store by digest, rebuilds the review context from
the stored descriptor and this worker's own ``checkouts_root``, calls exactly one function of
``crossguard_pipeline.stages`` with the ports this worker holds, stores the result and returns
its digest. Messages hold ids and digests only (``messages``).

Every method runs inside ``_boundary``: any exception becomes an ``ApplicationError`` whose
type is the exception's class name and whose text is written here, raised ``from None``. No
pipeline exception message, cause or context reaches Temporal's history.

Retries are idempotent. A stage's audit event is emitted only when the run's chain holds no event
for that stage; ``conclude`` and ``abort`` read the Check Run's status before changing it. The gate
emits one event per decision, and its second try takes the stored ones (``decisions``); its result
is stored after its events. ``conclude`` keeps the run record that an earlier try stored. A stage
that fails is tried again as a whole, also when only storing its result failed, so the second try
of a model stage can repeat its model calls (``workflow.STAGE_TRIES`` allows two tries).

A stage activity first checks that its attempt is still in flight in the state store. When it is
not (the attempt was superseded, timed out or finished) the activity returns the status
``superseded`` and touches no tree, no store entry and no audit chain. Where the trees live and who
removes them is in ``checkouts``. ``abort`` and ``finish`` do not make
this check: they close an attempt and must run whatever its state. The check reads the state store
through a read-only lookup (``AttemptLookup``); a worker never gets the state store's write side
unless its queue needs it.

Stated residuals:

* ``conclude`` stores the run record, publishes, then emits its audit event. If GitHub cannot be
  reached at any try, the check ends as failed (or stays for the reconciler) while the stored
  record names the gate's result; the attempt's last event says ``failed``. The stored record can
  also name a result that was never published when it was saved and storing its blob in the
  content store then failed. If only the audit store fails, and only after the publication, the
  published result of the gate stands.
* The emit-once check is read-then-emit and not atomic. A straggler racing a retry of the same
  stage could emit its audit event twice. The gate reads the chain again before it stores its
  result and refuses extra events, so such a race ends the review as failed; only an event that a
  straggler stores after that check stays on the chain, and no record names it. Two tries of
  ``conclude`` at the same moment can each store a run record; the later one stays, and the two
  can differ in ``ledger_head``.
* ``abort`` without a descriptor, or with one it cannot read, ends the unfinished Check Runs whose
  ``external_id`` is this run id; ``prepare`` reuses only such a run. A Check Run without an
  ``external_id`` is neither adopted nor swept (one made by an older version of the service stays
  for the reconciler).
* ``prepare`` creates the Check Run before anything else. A retry reuses the unfinished
  Check Run with this run id as ``external_id``; a listing that does not yet show the one just
  created, or a late try whose request GitHub answers slowly, can still lead to a second, which
  ``abort`` without a descriptor or the API's reconciler settles. That can cost one more review.
* A Check Run that GitHub refuses to create cannot show anything; the reconciler then starts the
  head again on every pass.
* A directory that a killed worker left stays until a review ends an hour or more later.
* A review whose process dies has no root span in its trace, and a stop signal that arrives while
  a span is being closed can lose that span.
* The trees live under ``checkouts_root`` of the worker that downloaded them. Workers that run
  later stages need the same directory (a shared volume); this module does not provide one.
"""

from __future__ import annotations

import asyncio
import functools
import html
import logging
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal, Protocol

import temporalio.exceptions
from pydantic import JsonValue
from temporalio import activity
from temporalio.exceptions import ApplicationError

from crossguard_api.config import ServiceConfig
from crossguard_api.context import MANIFEST_PATH, build_context
from crossguard_api.github_port import ReviewRefusedError, ServiceGitHub, refusal_summary
from crossguard_api.state import AttemptRow, AttemptStatus, StateStore
from crossguard_api.tarball import MAX_RESTORED, MAX_RESTORED_BYTES
from crossguard_contracts import (
    AuditEvent,
    AuditEventDraft,
    Conclusion,
    RunAttempt,
    RunRecord,
    Surface,
)
from crossguard_ops.llm import TracedProvider
from crossguard_ops.review import TracedRunner, TracedSandbox, describe, review_ended
from crossguard_ops.telemetry import ReviewIds, Telemetry, build_telemetry
from crossguard_pipeline import (
    CHECK_RUN_NAME,
    CheckRunHandle,
    LedgerHeadSource,
    LLMProvider,
    PatchSandboxPort,
    PullRequestRef,
    ReviewContext,
    RunAudit,
    ScanConfig,
    SubprocessRunner,
    stages,
)

from . import codec
from .checkouts import new_checkout, remove_abandoned, remove_checkout, remove_checkouts
from .context import ContextDescriptor, RefusedReview, rebuild
from .decisions import DecisionConflict, GateEvents
from .messages import (
    ACTIVITY_QUEUES,
    NON_RETRYABLE_TYPES,
    REFUSED,
    REVIEW_ORDER,
    STAGE_OUTPUT,
    STAGE_REFS,
    STATUSES,
    StageCall,
    StageResult,
    parse_run_id,
)
from .refs import ContentStore

_LOG = logging.getLogger("crossguard_worker.activities")

COMPONENT = "pipeline.temporal"
_SUPERSEDED = "superseded"
_COMPLETED = "completed"

MAX_ATTEMPTS: Final = 5
"""From this attempt on one head on, an attempt that did not finish is that head's result."""

PUBLISH_SECONDS: Final = 30.0
"""What must be left of a try's time to create a Check Run: the HTTP client's own timeout."""


class TimeLimitPassed(Exception):
    """This try is past its time limit. Temporal no longer takes its answer; nothing is done."""


class WorkerStopped(Exception):
    """The worker shut down during this try; the next one runs on another worker or later."""


class PortNotAvailable(Exception):
    """This worker's queue was not given the port a stage needs."""


class StageInputError(ValueError):
    """A message does not fit the activity it was sent to."""


class StageLedger(Protocol):
    """What the activities need from the audit sink; ``LedgerAuditSink`` satisfies it."""

    def emit(self, draft: AuditEventDraft) -> AuditEvent: ...

    def stored(self, chain_id: str) -> tuple[str, ...]: ...

    def finish_chain(self, chain_id: str) -> AuditEvent: ...


class AttemptLookup(Protocol):
    """Read access to the attempts in flight; every ``StateStore`` satisfies it."""

    def in_flight(self, repo: str, pr_number: int) -> tuple[AttemptRow, ...]: ...


def _no_export() -> Telemetry:
    return build_telemetry("crossguard-worker", None)


@dataclass(frozen=True)
class WorkerDeps:
    """What one worker holds. Only the ports its queue needs are set (see ``deps_for_queue``)."""

    queue: str
    store: ContentStore
    audit: StageLedger
    checkouts_root: Path
    github: ServiceGitHub | None = None
    state: StateStore | None = None
    service: ServiceConfig | None = None
    llm: LLMProvider | None = None
    sandbox: PatchSandboxPort | None = None
    attempts: AttemptLookup | None = None
    telemetry: Telemetry = field(default_factory=_no_export, repr=False)

    def github_port(self) -> ServiceGitHub:
        if self.github is None:
            raise PortNotAvailable(f"the {self.queue} queue holds no GitHub client")
        return self.github

    def state_store(self) -> StateStore:
        if self.state is None:
            raise PortNotAvailable(f"the {self.queue} queue holds no state store")
        return self.state

    def service_config(self) -> ServiceConfig:
        if self.service is None:
            raise PortNotAvailable(f"the {self.queue} queue holds no service configuration")
        return self.service

    def llm_port(self) -> LLMProvider:
        if self.llm is None:
            raise PortNotAvailable(f"the {self.queue} queue holds no model provider")
        return self.llm

    def sandbox_port(self) -> PatchSandboxPort:
        if self.sandbox is None:
            raise PortNotAvailable(f"the {self.queue} queue holds no patch sandbox")
        return self.sandbox

    def attempt_lookup(self) -> AttemptLookup:
        if self.attempts is None:
            raise PortNotAvailable(f"the {self.queue} queue holds no attempt lookup")
        return self.attempts


_QUEUE_PORTS: dict[str, frozenset[str]] = {
    "github": frozenset({"github", "state", "service"}),
    "scan": frozenset(),
    "llm": frozenset({"llm"}),
    "sandbox": frozenset({"sandbox"}),
}


def deps_for_queue(
    queue: str,
    *,
    store: ContentStore,
    audit: StageLedger,
    checkouts_root: Path,
    github: ServiceGitHub | None = None,
    state: StateStore | None = None,
    service: ServiceConfig | None = None,
    llm: LLMProvider | None = None,
    sandbox: PatchSandboxPort | None = None,
    attempts: AttemptLookup | None = None,
    telemetry: Telemetry | None = None,
) -> WorkerDeps:
    """Deps holding exactly the ports ``queue`` needs; any other port given is a ``ValueError``.

    Every queue may hold ``attempts``, the read-only lookup the in-flight check uses. The github
    queue also holds the full state store, and uses it as the lookup when none is given. Without
    ``telemetry`` nothing is exported.
    """
    allowed = _QUEUE_PORTS.get(queue)
    if allowed is None:
        raise ValueError(f"unknown queue {queue!r}")
    given = {
        "github": github,
        "state": state,
        "service": service,
        "llm": llm,
        "sandbox": sandbox,
    }
    for name, value in given.items():
        if value is not None and name not in allowed:
            raise ValueError(f"the {queue} queue does not hold a {name} port")
    return WorkerDeps(
        queue=queue,
        store=store,
        audit=audit,
        checkouts_root=checkouts_root,
        github=github,
        state=state,
        service=service,
        llm=llm,
        sandbox=sandbox,
        attempts=attempts if attempts is not None else state,
        telemetry=_no_export() if telemetry is None else telemetry,
    )


def _stopped() -> bool:
    """Whether the SDK asked this activity to stop, also when the exception was caught since."""
    return activity.in_activity() and activity.is_cancelled()


def _leave_if_stopped() -> None:
    """Asked before anything is published or recorded: pipeline code can have caught the signal
    and gone on with a result that only the stop explains."""
    if _stopped():
        raise temporalio.exceptions.CancelledError("stopped")


def _why_stopped() -> str | None:
    """The error type of a stop that nobody asked for: this try ends, its work is still wanted."""
    details = activity.cancellation_details() if activity.in_activity() else None
    if details is None:
        return None
    if details.timed_out:
        return TimeLimitPassed.__name__
    return WorkerStopped.__name__ if details.worker_shutdown else None


def _time_left(begun: float, *, reserve: float = 0.0) -> bool:
    """Whether a try that began at ``begun`` (monotonic) has more than ``reserve`` seconds left."""
    if not activity.in_activity():
        return True
    limit = activity.info().start_to_close_timeout
    return limit is None or time.monotonic() - begun < limit.total_seconds() - reserve


@contextmanager
def _boundary(stage: str) -> Generator[None]:
    """Turn any exception into an ``ApplicationError`` carrying the class name and nothing else.

    A stop signal (the worker shuts down, or the time limit passed) is raised by the SDK inside
    the activity's thread as an ordinary exception, so code that catches ``Exception`` can take it
    for a fault of its input and answer or fail with that. Whatever a stopped activity answered or
    raised is therefore dropped here. Both causes become an error that Temporal retries. A
    cancellation somebody asked for is passed on as the SDK's signal, and is not retried.
    """
    try:
        yield
        _leave_if_stopped()
    except (asyncio.CancelledError, temporalio.exceptions.CancelledError) as signal:
        why = _why_stopped()
        if why is not None:
            raise ApplicationError(f"{stage} stopped", type=why) from None
        raise signal from None  # without the text of an error that it interrupted
    except Exception as exc:
        if _stopped():
            why = _why_stopped()
            if why is not None:
                raise ApplicationError(f"{stage} stopped", type=why) from None
            raise temporalio.exceptions.CancelledError("stopped") from None
        name = type(exc).__name__
        raise ApplicationError(
            f"{stage} failed", type=name, non_retryable=name in NON_RETRYABLE_TYPES
        ) from None


class _HasRunId(Protocol):
    @property
    def run_id(self) -> str: ...


def _traced[M: _HasRunId](
    method: Callable[[ReviewActivities, M], StageResult],
) -> Callable[[ReviewActivities, M], StageResult]:
    """Run one activity in the span of its stage.

    The span is outside ``_boundary``, so it sees the final answer: a status word, or an
    ``ApplicationError`` whose type is a class name. The exception goes on as it is.
    """
    stage = method.__name__
    queue = ACTIVITY_QUEUES[stage]

    @functools.wraps(method)
    def traced(self: ReviewActivities, message: M) -> StageResult:
        attempt = activity.info().attempt if activity.in_activity() else 1
        ids = ReviewIds.from_run_id(message.run_id)
        try:
            with self.deps.telemetry.stage(
                ids, stage, driver="temporal", queue=queue, attempt=attempt
            ) as span:
                try:
                    result = method(self, message)
                except (asyncio.CancelledError, temporalio.exceptions.CancelledError) as signal:
                    span.failed("stopped", type(signal).__name__)
                    raise
                except ApplicationError as exc:
                    name = exc.type or type(exc).__name__
                    stopped = name in (TimeLimitPassed.__name__, WorkerStopped.__name__)
                    span.failed("stopped" if stopped else "failed", name)
                    raise
                # the status of ``abort`` and ``finish`` is the attempt's, not their own
                if stage not in ("abort", "finish") and result.status in (_SUPERSEDED, REFUSED):
                    span.outcome(result.status)
                return result
        except temporalio.exceptions.CancelledError:
            # the signal can also arrive while the span is opened or closed, outside ``_boundary``
            why = _why_stopped()
            if why is not None:
                raise ApplicationError(f"{stage} stopped", type=why) from None
            raise

    return traced


@dataclass(frozen=True)
class _Run:
    """One stage call after validation: the ids parsed from the run id."""

    acts: ReviewActivities
    call: StageCall
    repo: str
    pr_number: int
    head_sha: str
    attempt: int

    def load(self, key: str) -> Any:
        return codec.load(
            key if key != "trigger" else "pr", self.acts.deps.store.get(self.ref(key))
        )

    def ref(self, key: str) -> str:
        return self.call.refs[key]

    @property
    def ids(self) -> ReviewIds:
        return ReviewIds(self.call.run_id, self.repo, self.pr_number, self.head_sha)

    def llm(self) -> LLMProvider:
        return TracedProvider(self.acts.deps.llm_port(), self.acts.deps.telemetry, self.ids)

    def sandbox(self) -> PatchSandboxPort:
        return TracedSandbox(self.acts.deps.sandbox_port(), self.acts.deps.telemetry, self.ids)

    def descriptor(self) -> ContextDescriptor:
        found: ContextDescriptor = self.load("context")
        return found

    def context(self) -> ReviewContext:
        return rebuild(
            self.descriptor(),
            run_id=self.call.run_id,
            store=self.acts.deps.store,
            checkouts_root=self.acts.deps.checkouts_root,
        )


class ReviewActivities:
    def __init__(self, deps: WorkerDeps) -> None:
        self.deps = deps

    # ------------------------------------------------------------ registration

    def methods(self) -> dict[str, Callable[..., StageResult]]:
        """Activity name to bound method, for every activity this class defines."""
        return {name: getattr(self, name) for name in ACTIVITY_QUEUES}

    def for_queue(self, key: str) -> list[Callable[..., StageResult]]:
        """The bound methods a worker on queue ``key`` registers."""
        if key not in _QUEUE_PORTS:
            raise ValueError(f"unknown queue {key!r}")
        return [method for name, method in self.methods().items() if ACTIVITY_QUEUES[name] == key]

    # ------------------------------------------------------------ shared steps

    def _enter(self, stage: str, call: StageCall) -> _Run | None:
        """Validate a call; ``None`` when its attempt is no longer in flight."""
        if call.stage != stage:
            raise StageInputError(f"{stage} was sent a call for another stage")
        missing = [key for key in STAGE_REFS[stage] if key not in call.refs]
        if missing:
            raise StageInputError(f"{stage} was sent a call without {missing[0]}")
        run = self._parse(call.run_id, call)
        if not self._in_flight(run):
            return None
        return run

    def _parse(self, run_id: str, call: StageCall) -> _Run:
        try:
            repo, pr_number, head_sha, attempt = parse_run_id(run_id)
        except ValueError:
            raise StageInputError("the run id is malformed") from None
        return _Run(self, call, repo, pr_number, head_sha, attempt)

    def _in_flight(self, run: _Run) -> bool:
        rows = self.deps.attempt_lookup().in_flight(run.repo, run.pr_number)
        return any(row.run_id == run.call.run_id for row in rows)

    def _put(self, kind: str, value: object) -> str:
        return self.deps.store.put(kind, codec.dump(kind, value))

    def _emit_once(
        self,
        run_id: str,
        repo: str,
        pr_number: int,
        head_sha: str,
        surface: Surface,
        body: dict[str, JsonValue],
    ) -> None:
        name = body["stage"]
        for text in self.deps.audit.stored(run_id):
            if AuditEvent.model_validate_json(text).body.get("stage") == name:
                return
        _leave_if_stopped()
        place = self.deps.telemetry.place(ReviewIds(run_id, repo, pr_number, head_sha))
        self.deps.audit.emit(
            AuditEventDraft(
                ts=datetime.now(UTC),
                surface=surface,
                trace_id=place.trace_id,
                span_id=place.span_id,
                parent_span_id=place.parent_span_id,
                run_id=run_id,
                repo=repo,
                pr_number=pr_number,
                commit_sha=head_sha,
                component=COMPONENT,
                body=body,
                chain_id=run_id,
            )
        )

    def _stage_event(self, run: _Run, name: str) -> None:
        self._emit_once(
            run.call.run_id,
            run.repo,
            run.pr_number,
            run.head_sha,
            Surface.OPERATIONAL,
            {"stage": name, "status": _COMPLETED},
        )

    def _run(self, stage: str, call: StageCall, compute: Callable[[_Run], object]) -> StageResult:
        run = self._enter(stage, call)
        if run is None:
            return StageResult(call.run_id, stage, None, _SUPERSEDED)
        value = compute(run)
        self.deps.telemetry.annotate(describe(value))
        ref = self._put(STAGE_OUTPUT[stage], value)
        self._stage_event(run, stage)
        return StageResult(call.run_id, stage, ref, _COMPLETED)

    def _ledger_head(self) -> str | None:
        """The head of the audit ledger, when the sink can say it. This run is not in it yet."""
        audit = self.deps.audit
        return audit.ledger_head() if isinstance(audit, LedgerHeadSource) else None

    def _check_run_completed(self, run: _Run, check_run_id: int) -> bool:
        infos = self.deps.github_port().check_runs(
            run.repo, run.head_sha, CHECK_RUN_NAME, all_runs=True
        )
        return any(i.check_run_id == check_run_id and i.status == "completed" for i in infos)

    # ------------------------------------------------------------ github queue

    @activity.defn(name="prepare")
    @_traced
    def prepare(self, call: StageCall) -> StageResult:
        """Create the Check Run, download the trees and store the descriptor.

        Temporal can start the next try while the thread of this one runs on, so a try shares
        nothing with another: it has its own directory, and it publishes no result.
        """
        begun = time.monotonic()
        with _boundary("prepare"):
            run = self._enter("prepare", call)
            if run is None:
                return StageResult(call.run_id, "prepare", None, _SUPERSEDED)
            pr: PullRequestRef = run.load("trigger")
            if pr.run_id != call.run_id:
                raise StageInputError("the stored pull request belongs to another run")
            # first: whatever goes wrong below, or takes too long, has a Check Run to end
            handle = self._check_run(run, pr, begun)
            checkout = new_checkout(self.deps.checkouts_root, call.run_id)
            kept = False
            try:
                ref = self._store_context(pr, handle, checkout)
                if not self._in_flight(run):
                    # the attempt ended while this thread ran on past its time limit
                    return StageResult(call.run_id, "prepare", None, _SUPERSEDED)
                if not _time_left(begun):
                    raise TimeLimitPassed("prepare")
                self._emit_once(
                    call.run_id,
                    run.repo,
                    run.pr_number,
                    run.head_sha,
                    Surface.OPERATIONAL,
                    {"stage": "create_check_run", "status": _COMPLETED},
                )
                kept = True
                return StageResult(call.run_id, "prepare", ref, _COMPLETED)
            except ReviewRefusedError as refused:
                # an answer, not a result: only ``abort`` publishes it, and only if it is accepted
                reason = RefusedReview(call.run_id, handle.check_run_id, refused.reason)
                return StageResult(call.run_id, "prepare", self._put("refusal", reason), REFUSED)
            finally:
                if not kept:
                    remove_checkout(checkout)

    def _store_context(self, pr: PullRequestRef, handle: CheckRunHandle, checkout: Path) -> str:
        """Download the trees into ``checkout`` and store the descriptor; its digest."""
        github = self.deps.github_port()
        store = self.deps.store
        ctx = build_context(
            pr, github, self.deps.service_config(), self.deps.checkouts_root, root=checkout
        )
        manifest_text = github.file_at(pr.repo, github.default_branch(pr.repo), MANIFEST_PATH)
        descriptor = ContextDescriptor(
            pr=ctx.pr,
            check_run_id=handle.check_run_id,
            manifest_ref=None if manifest_text is None else store.put("manifest", manifest_text),
            checkout=checkout.name,
            trees=tuple(
                name
                for name, path in (
                    ("head", ctx.head_dir),
                    ("merge_base", ctx.merge_base_dir),
                    ("default", ctx.default_branch_dir),
                )
                if path is not None
            ),
            merge_base_sha=ctx.merge_base_sha,
            changed_files=ctx.changed_files,
            commit_message_refs=tuple(
                store.put("commit_message", message) for message in ctx.commit_messages
            ),
            commands=ctx.commands,
            allowlist=ctx.allowlist,
        )
        return self._put("context", descriptor)

    @activity.defn(name="check_eligibility")
    @_traced
    def check_eligibility(self, call: StageCall) -> StageResult:
        with _boundary("check_eligibility"):
            return self._run(
                "check_eligibility",
                call,
                lambda run: stages.check_eligibility(run.context(), self.deps.github_port()),
            )

    @activity.defn(name="conclude")
    @_traced
    def conclude(self, call: StageCall) -> StageResult:
        with _boundary("conclude"):
            run = self._enter("conclude", call)
            if run is None:
                return StageResult(call.run_id, "conclude", None, _SUPERSEDED)
            descriptor = run.descriptor()
            ctx = run.context()
            scanned: Any = run.load("scan")
            triaged: Any = run.load("triage")
            eligibility: Any = run.load("eligibility")
            verified: Any = run.load("verify")
            corroborated: Any = run.load("corroborate")
            patches: Any = run.load("patches")
            result: Any = run.load("gate")
            state = self.deps.state_store()
            text = state.run_record(call.run_id)
            kept = None if text is None else RunRecord.model_validate_json(text)
            record = RunRecord(
                run_id=ctx.pr.run_id,
                run=RunAttempt(
                    repo=ctx.pr.repo,
                    pr_number=ctx.pr.pr_number,
                    head_sha=ctx.pr.head_sha,
                    attempt=ctx.pr.attempt,
                ),
                gate_mode=ctx.gate_mode,
                would_conclude=result.would_conclude,
                published_conclusion=result.published_conclusion,
                eligibility=eligibility,
                triggers_fired=list(triaged.triggers),
                analysis_obtained=verified.obtained,
                analysis_not_obtained_reason=verified.not_obtained_reason,
                verdict_envelopes=[*verified.envelopes, *corroborated.stability_envelopes],
                ungrounded_count=corroborated.dropped_ungrounded,
                findings=list(result.findings),
                decisions=list(result.decisions),
                files_not_analysed=list(scanned.files_not_analysed),
                # the ledger can have moved since an earlier try stored the record
                ledger_head=self._ledger_head() if kept is None else kept.ledger_head,
            )
            self.deps.telemetry.annotate(
                {"harness.gate.conclusion": record.published_conclusion.value}
            )
            # stored first: a result whose reasons cannot be kept is not published
            if kept is None:
                state.save_run_record(record)
            elif kept != record:
                raise DecisionConflict("the stored run record differs from this try's")
            ref = self._put("record", record)
            github = self.deps.github_port()
            if not self._check_run_completed(run, descriptor.check_run_id):
                handle = CheckRunHandle(descriptor.check_run_id, CHECK_RUN_NAME)
                _leave_if_stopped()
                stages.conclude_check_run(
                    handle,
                    record,
                    github,
                    coverage=scanned.coverage,
                    proofs=patches,
                    not_sent=verified.not_sent,
                )
            self._stage_event(run, "conclude_check_run")
            return StageResult(call.run_id, "conclude", ref, _COMPLETED)

    @activity.defn(name="abort")
    @_traced
    def abort(self, result: StageResult) -> StageResult:
        with _boundary("abort"):
            if result.status not in (*STATUSES, REFUSED) or result.status == _COMPLETED:
                raise StageInputError("abort was sent a status it does not handle")
            run = self._parse(result.run_id, StageCall(result.run_id, "abort", {}))
            stage = result.stage if result.stage in REVIEW_ORDER else "prepare"
            if result.status == REFUSED:
                self._publish_refusal(run, result)
            elif (descriptor := self._readable_descriptor(result)) is not None:
                if not self._check_run_completed(run, descriptor.check_run_id):
                    self._abort_check_run(run, descriptor.check_run_id, result.status, stage)
            else:
                # prepare did not finish, the workflow did not see it finish, or the store is
                # what failed: end the unfinished Check Runs this attempt made, matched by
                # ``external_id``
                for check_run_id in self._own_unfinished_check_runs(run):
                    if result.status == "failed" and result.ref is None:
                        self._end_unfinished(run, check_run_id)
                    else:
                        self._abort_check_run(run, check_run_id, result.status, stage)
            return StageResult(result.run_id, "abort", None, result.status)

    def _check_run(self, run: _Run, pr: PullRequestRef, begun: float) -> CheckRunHandle:
        """The unfinished Check Run an earlier try of this attempt created, or a new one."""
        own = self._own_unfinished_check_runs(run)
        if own:
            return CheckRunHandle(own[0], CHECK_RUN_NAME)
        if not _time_left(begun, reserve=PUBLISH_SECONDS):
            raise TimeLimitPassed("prepare")
        return stages.create_check_run(pr, self.deps.github_port())

    def _read_for_abort(self, kind: str, ref: str) -> object | None:
        """A stored value, or ``None`` when it cannot be read.

        ``abort`` must end the Check Run also when the store is what ended the review, and it can
        find that Check Run through GitHub alone.
        """
        try:
            return codec.load(kind, self.deps.store.get(ref))
        except Exception as exc:
            _leave_if_stopped()
            _LOG.warning("abort cannot read its input kind=%s error=%s", kind, type(exc).__name__)
            return None

    def _readable_descriptor(self, result: StageResult) -> ContextDescriptor | None:
        """The descriptor of this attempt, or ``None`` when there is none to be read."""
        found = None if result.ref is None else self._read_for_abort("context", result.ref)
        if isinstance(found, ContextDescriptor) and found.pr.run_id == result.run_id:
            return found
        return None

    def _publish_refusal(self, run: _Run, result: StageResult) -> None:
        if result.ref is None:
            raise StageInputError("abort was sent a refusal without its reason")
        refusal = self._read_for_abort("refusal", result.ref)
        if refusal is None:
            # the reason is out of reach for now: the head is started again, as after a fault
            for check_run_id in self._own_unfinished_check_runs(run):
                self._end_unfinished(run, check_run_id)
            return
        if not isinstance(refusal, RefusedReview) or refusal.run_id != result.run_id:
            raise StageInputError("the refusal belongs to another run")
        if not self._check_run_completed(run, refusal.check_run_id):
            self.deps.github_port().conclude_check_run(
                refusal.check_run_id, Conclusion.FAILURE, refusal_summary(refusal.reason)
            )

    def _own_unfinished_check_runs(self, run: _Run) -> list[int]:
        """Ids of the unfinished Check Runs this attempt created.

        A Check Run carries the run id of its attempt in ``external_id`` (set when it is
        created). Only an exact match counts: a run with another or no ``external_id`` belongs to
        another attempt, another pull request on the same head SHA, or something this code did
        not make, and is never adopted or swept. The listing is the full one (``all_runs``),
        because the default shows only the latest run of the name, which a newer attempt shadows.
        """
        infos = self.deps.github_port().check_runs(
            run.repo, run.head_sha, CHECK_RUN_NAME, all_runs=True
        )
        return [
            info.check_run_id
            for info in infos
            if info.status != "completed" and info.external_id == run.call.run_id
        ]

    def _abort_check_run(self, run: _Run, check_run_id: int, status: str, stage: str) -> None:
        github = self.deps.github_port()
        if status == "failed":
            self._conclude_failure(run, check_run_id, stage)
            return
        if status == "timed_out" and run.attempt >= MAX_ATTEMPTS:
            self._end_unfinished(run, check_run_id)
            return
        conclusion: Literal["cancelled", "timed_out"] = (
            "cancelled" if status == _SUPERSEDED else "timed_out"
        )
        reason = (
            "a newer attempt replaced this one"
            if status == _SUPERSEDED
            else ("the run exceeded its time limit")
        )
        github.abort_check_run(
            check_run_id, conclusion, html.escape(f"CrossGuard stopped this run: {reason}.")
        )

    def _end_unfinished(self, run: _Run, check_run_id: int) -> None:
        """End the Check Run of an attempt that did not finish, for a cause that may pass.

        ``cancelled`` is no result, so the reconciler starts the head again. The cause may also be
        permanent and unknown here, so from attempt ``MAX_ATTEMPTS`` on the run ends as a failure,
        which is a result. The text must not blame the pull request.
        """
        github = self.deps.github_port()
        if run.attempt < MAX_ATTEMPTS:
            github.abort_check_run(
                check_run_id,
                "cancelled",
                html.escape("CrossGuard could not prepare this review. It will try again."),
            )
            return
        github.conclude_check_run(
            check_run_id,
            Conclusion.FAILURE,
            html.escape(
                "This pull request could not be reviewed: CrossGuard did not finish after several "
                "attempts. The cause is not known and may not be in the pull request. One possible "
                "cause is a .gitattributes file that hides or rewrites more than "
                f"{MAX_RESTORED} files, or more than {MAX_RESTORED_BYTES // 1024**2} MB, in the "
                "archive GitHub makes of a commit. Re-run this check to try again."
            ),
        )

    def _conclude_failure(self, run: _Run, check_run_id: int, stage: str) -> None:
        """End the review of an attempt in which ``stage`` failed and has no try left.

        This is a result, so the reconciler does not start the head again. The fault can be in
        storage, the network, GitHub or this service: the text must not blame the pull request.
        """
        self.deps.github_port().conclude_check_run(
            check_run_id,
            Conclusion.FAILURE,
            html.escape(
                f"This review could not be completed: the step {stage} failed. The cause is not "
                "known and may not be in the pull request. Re-run this check to try again."
            ),
        )

    @activity.defn(name="finish")
    @_traced
    def finish(self, result: StageResult) -> StageResult:
        with _boundary("finish"):
            try:
                final = AttemptStatus(result.status)
            except ValueError:
                raise StageInputError("finish was sent a status it does not know") from None
            run = self._parse(result.run_id, StageCall(result.run_id, "finish", {}))
            state = self.deps.state_store()
            self._emit_once(
                result.run_id,
                run.repo,
                run.pr_number,
                run.head_sha,
                Surface.OPERATIONAL,
                {"stage": "attempt", "status": final.value},
            )
            self.deps.audit.finish_chain(result.run_id)
            ended = state.end_attempt(result.run_id, final)
            # last, and never a reason to fail: a late try that still writes finds its attempt
            # ended and removes its own directory
            remove_checkouts(self.deps.checkouts_root, result.run_id)
            remove_abandoned(self.deps.checkouts_root)
            if ended:  # once per attempt: this call ended it
                review_ended(
                    self.deps.telemetry, state, result.run_id, final.value, requests_final=True
                )
            return StageResult(result.run_id, "finish", None, final.value)

    # ------------------------------------------------------------ scan queue

    @activity.defn(name="scan")
    @_traced
    def scan(self, call: StageCall) -> StageResult:
        def compute(run: _Run) -> object:
            ctx = run.context()
            if ctx.artifact_dir is not None:
                ctx.artifact_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            runner = TracedRunner(SubprocessRunner(), self.deps.telemetry, run.ids)
            return stages.scan(ctx, config=ScanConfig(runner=runner))

        with _boundary("scan"):
            return self._run("scan", call, compute)

    @activity.defn(name="manifest_checks")
    @_traced
    def manifest_checks(self, call: StageCall) -> StageResult:
        with _boundary("manifest_checks"):
            return self._run(
                "manifest_checks", call, lambda run: stages.manifest_checks(run.context())
            )

    @activity.defn(name="triage")
    @_traced
    def triage(self, call: StageCall) -> StageResult:
        def compute(run: _Run) -> object:
            scanned: Any = run.load("scan")
            policy: Any = run.load("policy")
            return stages.triage(
                run.context(),
                scanned.findings + policy,
                base_secret_files=scanned.base_secret_files,
            )

        with _boundary("triage"):
            return self._run("triage", call, compute)

    @activity.defn(name="gate")
    @_traced
    def gate(self, call: StageCall) -> StageResult:
        with _boundary("gate"):
            run = self._enter("gate", call)
            if run is None:
                return StageResult(call.run_id, "gate", None, _SUPERSEDED)
            ctx = run.context()
            triaged: Any = run.load("triage")
            eligibility: Any = run.load("eligibility")
            verified: Any = run.load("verify")
            corroborated: Any = run.load("corroborate")
            patches: Any = run.load("patches")
            events = GateEvents(
                self.deps.audit,
                call.run_id,
                place=lambda: self.deps.telemetry.place(run.ids),
                leave_if_stopped=_leave_if_stopped,
            )
            result = stages.gate(
                ctx,
                triaged,
                eligibility,
                verified,
                corroborated,
                patches,
                audit=RunAudit(ctx, events, component=COMPONENT),
            )
            self.deps.telemetry.annotate(describe(result))
            events.check_stored()
            ref = self._put("gate", result)
            return StageResult(call.run_id, "gate", ref, _COMPLETED)

    # ------------------------------------------------------------ llm queue

    @activity.defn(name="verify")
    @_traced
    def verify(self, call: StageCall) -> StageResult:
        def compute(run: _Run) -> object:
            triaged: Any = run.load("triage")
            eligibility: Any = run.load("eligibility")
            return stages.verify(run.context(), triaged, eligibility, run.llm())

        with _boundary("verify"):
            return self._run("verify", call, compute)

    @activity.defn(name="corroborate")
    @_traced
    def corroborate(self, call: StageCall) -> StageResult:
        def compute(run: _Run) -> object:
            triaged: Any = run.load("triage")
            verified: Any = run.load("verify")
            eligibility: Any = run.load("eligibility")
            return stages.corroborate(
                run.context(), triaged, verified, run.llm(), eligibility=eligibility
            )

        with _boundary("corroborate"):
            return self._run("corroborate", call, compute)

    @activity.defn(name="request_proof")
    @_traced
    def request_proof(self, call: StageCall) -> StageResult:
        def compute(run: _Run) -> object:
            triaged: Any = run.load("triage")
            corroborated: Any = run.load("corroborate")
            eligibility: Any = run.load("eligibility")
            findings = triaged.findings + corroborated.net_new_findings
            return stages.request_proof(
                run.context(), findings, corroborated, eligibility, run.llm()
            )

        with _boundary("request_proof"):
            return self._run("request_proof", call, compute)

    @activity.defn(name="propose_patch")
    @_traced
    def propose_patch(self, call: StageCall) -> StageResult:
        def compute(run: _Run) -> object:
            triaged: Any = run.load("triage")
            corroborated: Any = run.load("corroborate")
            eligibility: Any = run.load("eligibility")
            findings = triaged.findings + corroborated.net_new_findings
            return stages.propose_patch(
                run.context(), findings, corroborated, eligibility, run.llm()
            )

        with _boundary("propose_patch"):
            return self._run("propose_patch", call, compute)

    # ------------------------------------------------------------ sandbox queue

    @activity.defn(name="verify_patch")
    @_traced
    def verify_patch(self, call: StageCall) -> StageResult:
        def compute(run: _Run) -> object:
            triaged: Any = run.load("triage")
            corroborated: Any = run.load("corroborate")
            eligibility: Any = run.load("eligibility")
            proposals: Any = run.load("proposals")
            proofs: Any = run.load("proofs")
            findings = triaged.findings + corroborated.net_new_findings
            return stages.verify_patch(
                run.context(), findings, proposals, proofs, eligibility, run.sandbox()
            )

        with _boundary("verify_patch"):
            return self._run("verify_patch", call, compute)
