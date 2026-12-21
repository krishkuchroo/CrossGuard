"""The activities: one thin method per pipeline stage, callable without Temporal.

Each method loads its inputs from the content store by digest, rebuilds the review context from
the stored descriptor and this worker's own ``checkouts_root``, calls exactly one function of
``crossguard_pipeline.stages`` with the ports this worker holds, stores the result and returns
its digest. Messages hold ids and digests only (``messages``).

Every method runs inside ``_boundary``: any exception becomes an ``ApplicationError`` whose
type is the exception's class name and whose text is written here, raised ``from None``. No
pipeline exception message, cause or context reaches Temporal's history.

Retries are idempotent. A stage's audit event is emitted only when the run's chain holds no event
for that stage; ``conclude`` and ``abort`` read the Check Run's status before changing it.

A stage activity first checks that its attempt is still in flight in the state store. When it is
not (the attempt was superseded, timed out or finished) the activity returns the status
``superseded`` and touches no tree, no store entry and no audit chain, so a straggler cannot
write under an attempt directory after ``finish`` removed it. ``abort`` and ``finish`` do not make
this check: they close an attempt and must run whatever its state. The check reads the state store
through a read-only lookup (``AttemptLookup``); a worker never gets the state store's write side
unless its queue needs it.

Stated residuals:

* The emit-once check is read-then-emit and not atomic. A straggler racing a retry of the same
  stage could emit its audit event twice.
* ``abort`` without a descriptor aborts the unfinished Check Runs whose ``external_id`` is this
  run id; ``prepare`` reuses only such a run. A Check Run without an ``external_id`` is neither
  adopted nor swept (one made by an older version of the service stays for the reconciler).
* ``prepare`` creates the Check Run before it stores the descriptor. A retry reuses the unfinished
  Check Run with this run id as ``external_id``; a listing that does not yet show the one just
  created can still lead to a second, which ``abort`` without a descriptor or the API's
  reconciler settles.
* A refused commit can get two finished Check Runs, both ``failure``: when GitHub applies the
  conclusion but its answer is lost, and when ``prepare`` runs on past its time limit and the
  next try is refused as well.
* The trees live under ``checkouts_root`` of the worker that downloaded them. Workers that run
  later stages need the same directory (a shared volume); this module does not provide one.
"""

from __future__ import annotations

import asyncio
import hashlib
import html
import shutil
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol
from uuid import uuid4

import temporalio.exceptions
from pydantic import JsonValue
from temporalio import activity
from temporalio.exceptions import ApplicationError

from crossguard_api.config import ServiceConfig
from crossguard_api.context import MANIFEST_PATH, attempt_dir, build_context
from crossguard_api.github_port import ServiceGitHub, TreeRefusedError
from crossguard_api.state import AttemptRow, AttemptStatus, StateStore
from crossguard_contracts import (
    AuditEvent,
    AuditEventDraft,
    Conclusion,
    GateMode,
    RunAttempt,
    RunRecord,
    Surface,
)
from crossguard_pipeline import (
    CHECK_RUN_NAME,
    CheckRunHandle,
    LLMProvider,
    PatchSandboxPort,
    PullRequestRef,
    ReviewContext,
    stages,
)

from . import codec
from .context import ContextDescriptor, DescriptorError, rebuild
from .messages import (
    ACTIVITY_QUEUES,
    NON_RETRYABLE_TYPES,
    REVIEW_ORDER,
    STAGE_OUTPUT,
    STAGE_REFS,
    STATUSES,
    StageCall,
    StageResult,
    parse_run_id,
)
from .refs import ContentStore

COMPONENT = "pipeline.temporal"
_SUPERSEDED = "superseded"
_COMPLETED = "completed"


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
) -> WorkerDeps:
    """Deps holding exactly the ports ``queue`` needs; any other port given is a ``ValueError``.

    Every queue may hold ``attempts``, the read-only lookup the in-flight check uses. The github
    queue also holds the full state store, and uses it as the lookup when none is given.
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
    )


@contextmanager
def _boundary(stage: str) -> Generator[None]:
    """Turn any exception into an ``ApplicationError`` carrying the class name and nothing else."""
    try:
        yield
    except (asyncio.CancelledError, temporalio.exceptions.CancelledError):
        # a cancellation is the SDK's signal, not a failure: it must not become a retryable error
        raise
    except Exception as exc:
        name = type(exc).__name__
        raise ApplicationError(
            f"{stage} failed", type=name, non_retryable=name in NON_RETRYABLE_TYPES
        ) from None


@dataclass(frozen=True)
class _Run:
    """One stage call after validation: the ids parsed from the run id."""

    acts: ReviewActivities
    call: StageCall
    repo: str
    pr_number: int
    head_sha: str

    def load(self, key: str) -> Any:
        return codec.load(
            key if key != "trigger" else "pr", self.acts.deps.store.get(self.ref(key))
        )

    def ref(self, key: str) -> str:
        return self.call.refs[key]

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
            repo, pr_number, head_sha, _ = parse_run_id(run_id)
        except ValueError:
            raise StageInputError("the run id is malformed") from None
        return _Run(self, call, repo, pr_number, head_sha)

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
        self.deps.audit.emit(
            AuditEventDraft(
                ts=datetime.now(UTC),
                surface=surface,
                trace_id=hashlib.sha256(run_id.encode()).hexdigest()[:32],
                span_id=uuid4().hex[:16],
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
        ref = self._put(STAGE_OUTPUT[stage], compute(run))
        self._stage_event(run, stage)
        return StageResult(call.run_id, stage, ref, _COMPLETED)

    def _check_run_completed(self, run: _Run, check_run_id: int) -> bool:
        infos = self.deps.github_port().check_runs(
            run.repo, run.head_sha, CHECK_RUN_NAME, all_runs=True
        )
        return any(i.check_run_id == check_run_id and i.status == "completed" for i in infos)

    # ------------------------------------------------------------ github queue

    @activity.defn(name="prepare")
    def prepare(self, call: StageCall) -> StageResult:
        with _boundary("prepare"):
            run = self._enter("prepare", call)
            if run is None:
                return StageResult(call.run_id, "prepare", None, _SUPERSEDED)
            github = self.deps.github_port()
            pr: PullRequestRef = run.load("trigger")
            if pr.run_id != call.run_id:
                raise StageInputError("the stored pull request belongs to another run")
            try:
                ctx = build_context(
                    pr, github, self.deps.service_config(), self.deps.checkouts_root
                )
            except TreeRefusedError:
                # this commit's result: without a Check Run that says so nobody sees it, and the
                # reconciler starts the same head again on every pass
                if self._in_flight(run):
                    self._conclude_failure(run, self._check_run(run, pr).check_run_id, "prepare")
                raise
            if not self._in_flight(run):
                # the attempt ended while this thread ran on past its time limit
                shutil.rmtree(
                    attempt_dir(self.deps.checkouts_root, call.run_id), ignore_errors=True
                )
                return StageResult(call.run_id, "prepare", None, _SUPERSEDED)
            handle = self._check_run(run, ctx.pr)
            try:
                manifest_text = github.file_at(
                    pr.repo, github.default_branch(pr.repo), MANIFEST_PATH
                )
                store = self.deps.store
                descriptor = ContextDescriptor(
                    pr=ctx.pr,
                    check_run_id=handle.check_run_id,
                    manifest_ref=None
                    if manifest_text is None
                    else store.put("manifest", manifest_text),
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
                ref = self._put("context", descriptor)
            except Exception:
                self._conclude_failure(run, handle.check_run_id, "prepare")
                raise DescriptorError("the context could not be stored") from None
            self._emit_once(
                call.run_id,
                run.repo,
                run.pr_number,
                run.head_sha,
                Surface.OPERATIONAL,
                {"stage": "create_check_run", "status": _COMPLETED},
            )
            return StageResult(call.run_id, "prepare", ref, _COMPLETED)

    @activity.defn(name="check_eligibility")
    def check_eligibility(self, call: StageCall) -> StageResult:
        with _boundary("check_eligibility"):
            return self._run(
                "check_eligibility",
                call,
                lambda run: stages.check_eligibility(run.context(), self.deps.github_port()),
            )

    @activity.defn(name="conclude")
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
            result: Any = run.load("gate")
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
                verdict_envelopes=list(verified.envelopes),
                ungrounded_count=corroborated.dropped_ungrounded,
                findings=list(result.findings),
                decisions=list(result.decisions),
                files_not_analysed=list(scanned.files_not_analysed),
                ledger_head=None,
            )
            github = self.deps.github_port()
            if not self._check_run_completed(run, descriptor.check_run_id):
                handle = CheckRunHandle(descriptor.check_run_id, CHECK_RUN_NAME)
                stages.conclude_check_run(handle, record, github)
            self.deps.state_store().save_run_record(record)
            ref = self._put("record", record)
            self._stage_event(run, "conclude_check_run")
            return StageResult(call.run_id, "conclude", ref, _COMPLETED)

    @activity.defn(name="abort")
    def abort(self, result: StageResult) -> StageResult:
        with _boundary("abort"):
            if result.status not in STATUSES or result.status == _COMPLETED:
                raise StageInputError("abort was sent a status it does not handle")
            run = self._parse(result.run_id, StageCall(result.run_id, "abort", {}))
            stage = result.stage if result.stage in REVIEW_ORDER else "prepare"
            if result.ref is None:
                # prepare may have created a Check Run before the workflow saw it finish: abort
                # the unfinished ones this attempt made, matched by ``external_id``
                for check_run_id in self._own_unfinished_check_runs(run):
                    self._abort_check_run(run, check_run_id, result.status, stage)
            else:
                descriptor = codec.load("context", self.deps.store.get(result.ref))
                if not isinstance(descriptor, ContextDescriptor):
                    raise DescriptorError("the descriptor could not be read")
                if descriptor.pr.run_id != result.run_id:
                    raise DescriptorError("the descriptor belongs to another run")
                if not self._check_run_completed(run, descriptor.check_run_id):
                    self._abort_check_run(run, descriptor.check_run_id, result.status, stage)
            return StageResult(result.run_id, "abort", None, result.status)

    def _check_run(self, run: _Run, pr: PullRequestRef) -> CheckRunHandle:
        """The unfinished Check Run an earlier try of this attempt created, or a new one."""
        own = self._own_unfinished_check_runs(run)
        if own:
            return CheckRunHandle(own[0], CHECK_RUN_NAME)
        return stages.create_check_run(pr, self.deps.github_port())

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

    def _conclude_failure(self, run: _Run, check_run_id: int, stage: str) -> None:
        self.deps.github_port().conclude_check_run(
            check_run_id,
            Conclusion.FAILURE,
            html.escape(f"CrossGuard could not finish this run (stage {stage})."),
        )

    @activity.defn(name="finish")
    def finish(self, result: StageResult) -> StageResult:
        with _boundary("finish"):
            try:
                final = AttemptStatus(result.status)
            except ValueError:
                raise StageInputError("finish was sent a status it does not know") from None
            run = self._parse(result.run_id, StageCall(result.run_id, "finish", {}))
            state = self.deps.state_store()
            shutil.rmtree(attempt_dir(self.deps.checkouts_root, result.run_id), ignore_errors=True)
            self._emit_once(
                result.run_id,
                run.repo,
                run.pr_number,
                run.head_sha,
                Surface.OPERATIONAL,
                {"stage": "attempt", "status": final.value},
            )
            self.deps.audit.finish_chain(result.run_id)
            state.end_attempt(result.run_id, final)
            return StageResult(result.run_id, "finish", None, final.value)

    # ------------------------------------------------------------ scan queue

    @activity.defn(name="scan")
    def scan(self, call: StageCall) -> StageResult:
        def compute(run: _Run) -> object:
            ctx = run.context()
            if ctx.artifact_dir is not None:
                ctx.artifact_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            return stages.scan(ctx)

        with _boundary("scan"):
            return self._run("scan", call, compute)

    @activity.defn(name="manifest_checks")
    def manifest_checks(self, call: StageCall) -> StageResult:
        with _boundary("manifest_checks"):
            return self._run(
                "manifest_checks", call, lambda run: stages.manifest_checks(run.context())
            )

    @activity.defn(name="triage")
    def triage(self, call: StageCall) -> StageResult:
        def compute(run: _Run) -> object:
            scanned: Any = run.load("scan")
            policy: Any = run.load("policy")
            return stages.triage(run.context(), scanned.findings + policy)

        with _boundary("triage"):
            return self._run("triage", call, compute)

    @activity.defn(name="gate")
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
            result = stages.gate(ctx, triaged, eligibility, verified, corroborated, patches)
            ref = self._put("gate", result)
            self._emit_once(
                call.run_id,
                run.repo,
                run.pr_number,
                run.head_sha,
                Surface.DECISION,
                {
                    "stage": "gate",
                    "would_conclude": result.would_conclude.value,
                    "published_conclusion": result.published_conclusion.value,
                    "shadow": ctx.gate_mode is GateMode.SHADOW,
                },
            )
            return StageResult(call.run_id, "gate", ref, _COMPLETED)

    # ------------------------------------------------------------ llm queue

    @activity.defn(name="verify")
    def verify(self, call: StageCall) -> StageResult:
        def compute(run: _Run) -> object:
            triaged: Any = run.load("triage")
            eligibility: Any = run.load("eligibility")
            return stages.verify(run.context(), triaged, eligibility, self.deps.llm_port())

        with _boundary("verify"):
            return self._run("verify", call, compute)

    @activity.defn(name="corroborate")
    def corroborate(self, call: StageCall) -> StageResult:
        def compute(run: _Run) -> object:
            triaged: Any = run.load("triage")
            verified: Any = run.load("verify")
            return stages.corroborate(run.context(), triaged, verified, self.deps.llm_port())

        with _boundary("corroborate"):
            return self._run("corroborate", call, compute)

    @activity.defn(name="request_proof")
    def request_proof(self, call: StageCall) -> StageResult:
        def compute(run: _Run) -> object:
            triaged: Any = run.load("triage")
            corroborated: Any = run.load("corroborate")
            eligibility: Any = run.load("eligibility")
            findings = triaged.findings + corroborated.net_new_findings
            return stages.request_proof(
                run.context(), findings, corroborated, eligibility, self.deps.llm_port()
            )

        with _boundary("request_proof"):
            return self._run("request_proof", call, compute)

    @activity.defn(name="propose_patch")
    def propose_patch(self, call: StageCall) -> StageResult:
        def compute(run: _Run) -> object:
            triaged: Any = run.load("triage")
            corroborated: Any = run.load("corroborate")
            eligibility: Any = run.load("eligibility")
            findings = triaged.findings + corroborated.net_new_findings
            return stages.propose_patch(
                run.context(), findings, corroborated, eligibility, self.deps.llm_port()
            )

        with _boundary("propose_patch"):
            return self._run("propose_patch", call, compute)

    # ------------------------------------------------------------ sandbox queue

    @activity.defn(name="verify_patch")
    def verify_patch(self, call: StageCall) -> StageResult:
        def compute(run: _Run) -> object:
            triaged: Any = run.load("triage")
            corroborated: Any = run.load("corroborate")
            eligibility: Any = run.load("eligibility")
            proposals: Any = run.load("proposals")
            proofs: Any = run.load("proofs")
            findings = triaged.findings + corroborated.net_new_findings
            return stages.verify_patch(
                run.context(), findings, proposals, proofs, eligibility, self.deps.sandbox_port()
            )

        with _boundary("verify_patch"):
            return self._run("verify_patch", call, compute)
