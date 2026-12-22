"""The in-process attempt runner: one attempt per head SHA and number, run to a Check Run.

``submit`` allocates the attempt number, supersedes every attempt of the same pull request that
is still in flight, records the new one and queues it on ``max_concurrent_runs`` workers. The
worker builds the review context, calls ``run_review`` and leaves a Check Run that is never
``in_progress``: concluded by the pipeline, aborted ``cancelled`` or ``timed_out``, or concluded
``failure`` with a summary that names the exception type and nothing else.

``run_review`` is synchronous and not edited here, so superseding and the run deadline are
cooperative. Each attempt gets port wrappers that check its cancel flag and deadline before
every GitHub, audit, model and sandbox call; a flagged attempt stops at its next port call,
which is at most one stage away because the pipeline audits at every stage boundary.

Stated residual: until the Temporal driver lands (phase 5), this process both holds the GitHub
App key and runs the pipeline, including the trees of untrusted pull requests. Phase 5 moves
the pipeline to workers that hold neither.
"""

from __future__ import annotations

import html
import logging
import shutil
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Literal, Protocol

from crossguard_contracts import AuditEvent, AuditEventDraft, Conclusion, Provider, Surface
from crossguard_ops.llm import TracedProvider
from crossguard_ops.review import StageMarks, TracedSandbox, review_ended
from crossguard_ops.telemetry import (
    ReviewIds,
    Telemetry,
    build_telemetry,
    root_span_id_of,
    trace_id_of,
)
from crossguard_pipeline import (
    CHECK_RUN_NAME,
    EligibilityFacts,
    LedgerHeadSource,
    LLMProvider,
    LLMRequest,
    LLMResponse,
    PatchSandboxPort,
    PatchSandboxRequest,
    PatchSandboxResult,
    Ports,
    PullRequestLocator,
    PullRequestRef,
    ReviewContext,
    run_review,
)

from .config import ServiceConfig
from .context import attempt_dir, build_context
from .events import Trigger
from .github_port import (
    CheckRunInfo,
    Comparison,
    IssueComment,
    OpenPullRequest,
    ReviewRefusedError,
    ServiceGitHub,
    refusal_summary,
)
from .ports import PortsFactory
from .state import AttemptStatus, StateStore

_LOG = logging.getLogger("crossguard_api.runner")

COMPONENT: Final = "api.runner"
_KEEP_FINISHED: Final = 256

BuildContext = Callable[[PullRequestRef, ServiceGitHub, ServiceConfig, Path], ReviewContext]


class AttemptSuperseded(Exception):
    """A newer attempt of the same pull request replaced this one."""


class AttemptTimedOut(Exception):
    """The attempt ran past ``run_timeout_seconds``."""


class AuditLedger(Protocol):
    """What the runner needs from the audit sink; ``LedgerAuditSink`` satisfies it."""

    def emit(self, draft: AuditEventDraft) -> AuditEvent: ...

    def finish_chain(self, chain_id: str) -> AuditEvent: ...


class _Control:
    """The cancel flag and deadline of one attempt."""

    def __init__(self, clock: Callable[[], float], timeout_seconds: float) -> None:
        self.cancel = threading.Event()
        self._clock = clock
        self._timeout = timeout_seconds
        self._deadline: float | None = None

    def start(self) -> None:
        self._deadline = self._clock() + self._timeout

    def check(self) -> None:
        if self.cancel.is_set():
            raise AttemptSuperseded
        if self._deadline is not None and self._clock() > self._deadline:
            raise AttemptTimedOut


@dataclass
class _Attempt:
    pr: PullRequestRef
    control: _Control
    future: Future[AttemptStatus] | None = None
    check_run_id: int | None = None
    concluded: bool = False
    held: bool = True

    @property
    def run_id(self) -> str:
        return self.pr.run_id


class AttemptGitHub:
    """Checks the attempt's flag and deadline, then calls GitHub.

    ``create_check_run`` hands back the Check Run the runner created before building the
    context, so the pipeline's first stage does not make a second one. ``conclude_check_run``
    records that the Check Run is finished, so nothing is published over it.
    """

    def __init__(self, inner: ServiceGitHub, attempt: _Attempt) -> None:
        self._inner = inner
        self._attempt = attempt

    def create_check_run(self, pr: PullRequestRef, name: str) -> int:
        del pr, name
        self._attempt.control.check()
        check_run_id = self._attempt.check_run_id
        if check_run_id is None:
            raise RuntimeError("the attempt has no Check Run")
        return check_run_id

    def conclude_check_run(self, check_run_id: int, conclusion: Conclusion, summary: str) -> None:
        self._attempt.control.check()
        self._inner.conclude_check_run(check_run_id, conclusion, summary)
        if check_run_id == self._attempt.check_run_id:
            self._attempt.concluded = True

    def eligibility_facts(self, pr: PullRequestRef) -> EligibilityFacts:
        self._attempt.control.check()
        return self._inner.eligibility_facts(pr)

    def pull_request(self, locator: PullRequestLocator, *, attempt: int = 1) -> PullRequestRef:
        self._attempt.control.check()
        return self._inner.pull_request(locator, attempt=attempt)

    def abort_check_run(
        self, check_run_id: int, conclusion: Literal["cancelled", "timed_out"], summary: str
    ) -> None:
        self._inner.abort_check_run(check_run_id, conclusion, summary)
        if check_run_id == self._attempt.check_run_id:
            self._attempt.concluded = True

    def open_pull_requests(self, repo: str) -> tuple[OpenPullRequest, ...]:
        self._attempt.control.check()
        return self._inner.open_pull_requests(repo)

    def check_runs(
        self, repo: str, head_sha: str, name: str, *, all_runs: bool = False
    ) -> tuple[CheckRunInfo, ...]:
        self._attempt.control.check()
        return self._inner.check_runs(repo, head_sha, name, all_runs=all_runs)

    def default_branch(self, repo: str) -> str:
        self._attempt.control.check()
        return self._inner.default_branch(repo)

    def file_at(self, repo: str, ref: str, path: str) -> str | None:
        self._attempt.control.check()
        return self._inner.file_at(repo, ref, path)

    def compare(self, repo: str, base_sha: str, head_sha: str) -> Comparison:
        self._attempt.control.check()
        return self._inner.compare(repo, base_sha, head_sha)

    def issue_comments(self, repo: str, pr_number: int) -> tuple[IssueComment, ...]:
        self._attempt.control.check()
        return self._inner.issue_comments(repo, pr_number)

    def download_tree(self, repo: str, sha: str, dest: Path) -> Path:
        self._attempt.control.check()
        return self._inner.download_tree(repo, sha, dest)


class AttemptAudit:
    """Checks the attempt's flag and deadline, then emits.

    With ``marks``, the event takes the ids of the open stage span in place of the pipeline's
    random ones, and then ends that span.
    """

    def __init__(
        self, inner: AuditLedger, control: _Control, marks: StageMarks | None = None
    ) -> None:
        self._inner = inner
        self._control = control
        self._marks = marks

    def emit(self, draft: AuditEventDraft) -> AuditEvent:
        self._control.check()
        if self._marks is None:
            return self._inner.emit(draft)
        event = self._inner.emit(self._marks.place(draft))
        self._marks.passed(draft)
        return event

    def ledger_head(self) -> str | None:
        """The inner sink's ledger head; ``None`` when that sink keeps no ledger."""
        self._control.check()
        return self._inner.ledger_head() if isinstance(self._inner, LedgerHeadSource) else None


class _AttemptLLM:
    def __init__(self, inner: LLMProvider, control: _Control) -> None:
        self._inner = inner
        self._control = control

    @property
    def provider(self) -> Provider:
        return self._inner.provider

    def complete(self, request: LLMRequest) -> LLMResponse:
        self._control.check()
        return self._inner.complete(request)


class _AttemptSandbox:
    def __init__(self, inner: PatchSandboxPort, control: _Control) -> None:
        self._inner = inner
        self._control = control

    def run(self, request: PatchSandboxRequest) -> PatchSandboxResult:
        self._control.check()
        return self._inner.run(request)


def _ids(pr: PullRequestRef) -> ReviewIds:
    return ReviewIds(pr.run_id, pr.repo, pr.pr_number, pr.head_sha)


def _unfinished(cause: str) -> str:
    return html.escape(f"CrossGuard could not finish this run ({cause}).")


class AttemptRunner:
    def __init__(
        self,
        config: ServiceConfig,
        github: ServiceGitHub,
        state: StateStore,
        audit: AuditLedger,
        *,
        ports: PortsFactory | None = None,
        build: BuildContext = build_context,
        clock: Callable[[], float] = time.monotonic,
        telemetry: Telemetry | None = None,
    ) -> None:
        self._telemetry = (
            build_telemetry("crossguard-api", None) if telemetry is None else telemetry
        )
        self._config = config
        self._github = github
        self._state = state
        self._audit = audit
        self._ports = PortsFactory() if ports is None else ports
        self._build = build
        self._clock = clock
        self._lock = threading.Lock()
        self._attempts: OrderedDict[str, _Attempt] = OrderedDict()
        self._executor = ThreadPoolExecutor(
            max_workers=config.max_concurrent_runs, thread_name_prefix="crossguard-attempt"
        )

    # ------------------------------------------------------------ queries

    def active(self, repo: str, pr_number: int) -> tuple[str, ...]:
        """Run ids this runner holds (queued or running) for one pull request."""
        with self._lock:
            return tuple(
                run_id
                for run_id, held in self._attempts.items()
                if held.held and (held.pr.repo, held.pr.pr_number) == (repo, pr_number)
            )

    def wait(self, run_id: str, timeout: float) -> AttemptStatus:
        """The final status of an attempt this runner started; ``TimeoutError`` if not yet."""
        with self._lock:
            found = self._attempts.get(run_id)
        if found is None or found.future is None:
            raise KeyError("unknown run id")
        return found.future.result(timeout=timeout)

    # ------------------------------------------------------------ submitting

    def submit(self, trigger: Trigger) -> str:
        """Queue an attempt, superseding the pull request's in-flight ones; return its run id."""
        if isinstance(trigger, PullRequestLocator):
            # the run id needs the head SHA, and the API's answer wins over the locator's
            pr = self._github.pull_request(trigger)
        else:
            pr = trigger
        with self._lock:
            attempt_number = self._state.next_attempt(pr.repo, pr.pr_number, pr.head_sha)
            pr = replace(pr, attempt=attempt_number)
            attempt = _Attempt(pr, _Control(self._clock, self._config.run_timeout_seconds))
            self._supersede_locked(pr.repo, pr.pr_number)
            self._state.begin_attempt(
                pr.run_id, pr.repo, pr.pr_number, pr.head_sha, pr.attempt, pr.entry
            )
            self._telemetry.review_begun(pr.run_id)
            self._attempts[pr.run_id] = attempt
            attempt.future = self._executor.submit(self._work, attempt)
        return pr.run_id

    def _supersede_locked(self, repo: str, pr_number: int) -> None:
        for held in self._attempts.values():
            if held.held and (held.pr.repo, held.pr.pr_number) == (repo, pr_number):
                held.control.cancel.set()
        for row in self._state.in_flight(repo, pr_number):
            existing = self._attempts.get(row.run_id)
            if (existing is None or not existing.held) and self._state.end_attempt(
                row.run_id, AttemptStatus.SUPERSEDED
            ):
                self._ended(row.run_id, AttemptStatus.SUPERSEDED, requests_final=False)

    def settle_orphans(self, repo: str, pr_number: int) -> int:
        """End stored attempts this runner does not hold (a dead process's) as ``failed``."""
        settled = 0
        with self._lock:
            for row in self._state.in_flight(repo, pr_number):
                existing = self._attempts.get(row.run_id)
                held = existing is not None and existing.held
                if not held and self._state.end_attempt(row.run_id, AttemptStatus.FAILED):
                    settled += 1
                    self._ended(row.run_id, AttemptStatus.FAILED, requests_final=False)
        return settled

    def _ended(self, run_id: str, status: AttemptStatus, *, requests_final: bool) -> None:
        """The root span and the metrics of an attempt that the caller has just ended."""
        review_ended(
            self._telemetry, self._state, run_id, status.value, requests_final=requests_final
        )

    def shutdown(self, *, supersede_running: bool) -> None:
        """Stop accepting work and wait for the workers; optionally flag every live attempt."""
        if supersede_running:
            with self._lock:
                for held in self._attempts.values():
                    if held.held:
                        held.control.cancel.set()
        self._executor.shutdown(wait=True)

    # ------------------------------------------------------------ the worker

    def _work(self, attempt: _Attempt) -> AttemptStatus:
        status = AttemptStatus.FAILED
        marks = StageMarks(self._telemetry, _ids(attempt.pr))
        try:
            status = self._execute(attempt, marks)
        except Exception as exc:
            marks.fail("failed", type(exc).__name__)
            _LOG.error("attempt crashed run=%s error=%s", attempt.run_id, type(exc).__name__)
        finally:
            marks.close()
            self._finish(attempt, status)
        return status

    def _execute(self, attempt: _Attempt, marks: StageMarks) -> AttemptStatus:
        pr = attempt.pr
        control = attempt.control
        if control.cancel.is_set():
            marks.fail("superseded", AttemptSuperseded.__name__)
            return AttemptStatus.SUPERSEDED
        control.start()
        try:
            attempt.check_run_id = self._github.create_check_run(pr, CHECK_RUN_NAME)
        except Exception as exc:
            marks.fail("failed", type(exc).__name__)
            _LOG.error(
                "check run not created run=%s repository=%d error=%s",
                attempt.run_id,
                pr.repo_id,
                type(exc).__name__,
            )
            return AttemptStatus.FAILED
        github = AttemptGitHub(self._github, attempt)
        telemetry, ids = self._telemetry, _ids(pr)
        try:
            ctx = self._build(pr, github, self._config, self._config.workdir)
            outcome = run_review(
                ctx,
                Ports(
                    llm=_AttemptLLM(TracedProvider(self._ports.llm(), telemetry, ids), control),
                    github=github,
                    sandbox=_AttemptSandbox(
                        TracedSandbox(self._ports.sandbox(), telemetry, ids), control
                    ),
                    audit=AttemptAudit(self._audit, control, marks),
                ),
            )
            if not attempt.concluded:
                # the pipeline returned without publishing a conclusion: fail closed
                self._publish_failure(attempt, _unfinished("NoConclusion"))
                return AttemptStatus.FAILED
            self._state.save_run_record(outcome.record)
        except AttemptSuperseded:
            marks.fail("superseded", AttemptSuperseded.__name__)
            self._publish_abort(attempt, "cancelled", "a newer attempt replaced this one")
            return AttemptStatus.SUPERSEDED
        except AttemptTimedOut:
            marks.fail("stopped", AttemptTimedOut.__name__)
            self._publish_abort(attempt, "timed_out", "the run exceeded its time limit")
            return AttemptStatus.TIMED_OUT
        except Exception as exc:
            marks.fail(
                "refused" if isinstance(exc, ReviewRefusedError) else "failed", type(exc).__name__
            )
            _LOG.error(
                "attempt failed run=%s repository=%d error=%s",
                attempt.run_id,
                pr.repo_id,
                type(exc).__name__,
            )
            self._publish_failure(
                attempt,
                refusal_summary(exc.reason)
                if isinstance(exc, ReviewRefusedError)
                else _unfinished(type(exc).__name__),
            )
            return AttemptStatus.FAILED
        return AttemptStatus.COMPLETED

    # ------------------------------------------------------------ publishing

    def _publish_abort(
        self, attempt: _Attempt, conclusion: Literal["cancelled", "timed_out"], reason: str
    ) -> None:
        if attempt.concluded or attempt.check_run_id is None:
            return
        try:
            self._github.abort_check_run(
                attempt.check_run_id,
                conclusion,
                html.escape(f"CrossGuard stopped this run: {reason}."),
            )
            attempt.concluded = True
        except Exception as exc:
            _LOG.error("abort not published run=%s error=%s", attempt.run_id, type(exc).__name__)

    def _publish_failure(self, attempt: _Attempt, summary: str) -> None:
        if attempt.concluded or attempt.check_run_id is None:
            return
        try:
            self._github.conclude_check_run(attempt.check_run_id, Conclusion.FAILURE, summary)
            attempt.concluded = True
        except Exception as exc:
            _LOG.error("failure not published run=%s error=%s", attempt.run_id, type(exc).__name__)

    # ------------------------------------------------------------ closing an attempt

    def _finish(self, attempt: _Attempt, status: AttemptStatus) -> None:
        """Always: remove the trees, one final audit event, finish the chain, end the attempt."""
        pr = attempt.pr
        run_id = attempt.run_id
        try:
            shutil.rmtree(attempt_dir(self._config.workdir, run_id), ignore_errors=True)
        except Exception as exc:
            _LOG.error("workdir not removed run=%s error=%s", run_id, type(exc).__name__)
        try:
            self._audit.emit(
                AuditEventDraft(
                    ts=datetime.now(UTC),
                    surface=Surface.OPERATIONAL,
                    trace_id=trace_id_of(run_id),
                    span_id=root_span_id_of(run_id),
                    run_id=run_id,
                    repo=pr.repo,
                    pr_number=pr.pr_number,
                    commit_sha=pr.head_sha,
                    component=COMPONENT,
                    body={"stage": "attempt", "status": status.value},
                    chain_id=run_id,
                )
            )
        except Exception as exc:
            _LOG.error("final audit event not written run=%s error=%s", run_id, type(exc).__name__)
        try:
            self._audit.finish_chain(run_id)
        except Exception as exc:
            _LOG.error("chain not finished run=%s error=%s", run_id, type(exc).__name__)
        try:
            if self._state.end_attempt(run_id, status):
                self._ended(run_id, status, requests_final=True)
        except Exception as exc:
            _LOG.error("attempt not ended run=%s error=%s", run_id, type(exc).__name__)
        with self._lock:
            attempt.held = False
            while len(self._attempts) > _KEEP_FINISHED:
                oldest, found = next(iter(self._attempts.items()))
                if found.held:
                    break
                del self._attempts[oldest]
        _LOG.info("attempt ended run=%s repository=%d status=%s", run_id, pr.repo_id, status.value)
