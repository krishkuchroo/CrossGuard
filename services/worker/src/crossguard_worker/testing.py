"""Helpers for the worker's tests: a seeded review and the activities called by hand.

Self-contained like ``crossguard_api.testing``: the runtime package never imports the testkit.
Nothing here starts a Temporal server or touches the network.
"""

from __future__ import annotations

import asyncio
import threading
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from crossguard_api.config import AllowlistConfig, RepositoryEntry, ServiceConfig
from crossguard_api.github_port import Comparison, IssueComment
from crossguard_api.ports import PortsFactory
from crossguard_api.state import MemoryStateStore
from crossguard_api.testing import FakeServiceGitHub
from crossguard_audit import LedgerAuditSink, MemoryChainStore
from crossguard_ops.telemetry import Telemetry
from crossguard_pipeline import PullRequestRef

from . import codec
from .activities import ReviewActivities, deps_for_queue
from .messages import (
    ACTIVITY_QUEUES,
    REFUSED,
    REVIEW_ORDER,
    STAGE_OUTPUT,
    STAGE_REFS,
    ReviewWorkflowInput,
    StageCall,
    StageResult,
)
from .refs import MemoryContentStore
from .submitter import DuplicateRun

REPO = "example-org/acme-ledger"
HEAD = "a" * 40
BASE = "b" * 40
MERGE_BASE = "c" * 40


@dataclass
class SeededReview:
    github: FakeServiceGitHub
    state: MemoryStateStore
    sink: LedgerAuditSink
    store: MemoryContentStore
    blobs: dict[str, tuple[str, str]]
    """The store's backing dict, so a test can alter a stored body."""
    activities: dict[str, ReviewActivities]
    """Queue key to the activities of a worker on that queue."""
    pr: PullRequestRef
    trigger_ref: str
    config: ServiceConfig
    checkouts_root: Path

    @property
    def run_id(self) -> str:
        return self.pr.run_id


def service_config(tmp_path: Path) -> ServiceConfig:
    return ServiceConfig.model_validate(
        {
            "app_id": 1,
            "private_key_file": tmp_path / "key",
            "webhook_secret_file": tmp_path / "secret",
            "workdir": tmp_path / "work",
            "allowlist": AllowlistConfig(
                installation_ids=frozenset({9001}),
                repositories=(RepositoryEntry(id=5001, full_name=REPO),),
                user_ids=frozenset({111}),
            ),
        }
    )


def seeded_review(
    tmp_path: Path,
    *,
    marker: str,
    manifest_text: str | None = None,
    telemetry: Telemetry | None = None,
) -> SeededReview:
    """A pull request whose body, head file, commit message and comment each hold ``marker``."""
    pr = PullRequestRef(
        repo=REPO,
        repo_id=5001,
        pr_number=12,
        head_sha=HEAD,
        base_sha=BASE,
        base_ref="main",
        head_repo_id=5001,
        author_id=111,
        installation_id=9001,
        body=f"description {marker}",
    )
    github = FakeServiceGitHub()
    github.add_pull_request(pr)
    github.set_tree(REPO, HEAD, {"app/main.py": f"# {marker}\n"})
    github.set_tree(REPO, MERGE_BASE, {"app/main.py": "# before\n"})
    github.set_tree(REPO, "main", {"README.md": "docs\n"})
    github.set_comparison(
        REPO, BASE, HEAD, Comparison(MERGE_BASE, (), (f"change the entry point {marker}",))
    )
    github.add_comment(REPO, pr.pr_number, IssueComment(1, 222, f"a remark {marker}"))
    if manifest_text is not None:
        github.set_file(REPO, "main", "security-arch.yaml", manifest_text)
    config = service_config(tmp_path)
    checkouts_root = tmp_path / "checkouts"
    state = MemoryStateStore()
    state.begin_attempt(pr.run_id, REPO, pr.pr_number, HEAD, pr.attempt, pr.entry)
    sink = LedgerAuditSink(MemoryChainStore())
    blobs: dict[str, tuple[str, str]] = {}
    store = MemoryContentStore(blobs)
    ports = PortsFactory()
    root = checkouts_root
    activities = {
        "github": ReviewActivities(
            deps_for_queue(
                "github",
                store=store,
                audit=sink,
                checkouts_root=root,
                github=github,
                state=state,
                service=config,
                telemetry=telemetry,
            )
        ),
        "scan": ReviewActivities(
            deps_for_queue(
                "scan",
                store=store,
                audit=sink,
                checkouts_root=root,
                attempts=state,
                telemetry=telemetry,
            )
        ),
        "llm": ReviewActivities(
            deps_for_queue(
                "llm",
                store=store,
                audit=sink,
                checkouts_root=root,
                llm=ports.llm(),
                attempts=state,
                telemetry=telemetry,
            )
        ),
        "sandbox": ReviewActivities(
            deps_for_queue(
                "sandbox",
                store=store,
                audit=sink,
                checkouts_root=root,
                sandbox=ports.sandbox(),
                attempts=state,
                telemetry=telemetry,
            )
        ),
    }
    return SeededReview(
        github=github,
        state=state,
        sink=sink,
        store=store,
        blobs=blobs,
        activities=activities,
        pr=pr,
        trigger_ref=store.put("pr", codec.dump("pr", pr)),
        config=config,
        checkouts_root=checkouts_root,
    )


def call_stage(
    seeded: SeededReview, stage: str, refs: dict[str, str]
) -> tuple[StageCall, StageResult]:
    """Call one stage activity on its queue's instance with the refs ``STAGE_REFS`` names."""
    call = StageCall(seeded.run_id, stage, {key: refs[key] for key in STAGE_REFS[stage]})
    method = seeded.activities[ACTIVITY_QUEUES[stage]].methods()[stage]
    return call, method(call)


def run_by_hand(seeded: SeededReview, *, finish: bool = True) -> list[object]:
    """Call each activity in workflow order on its queue's instance, then ``finish``.

    Returns every message passed and returned, in order. A stage that does not answer
    ``completed`` ends the run: the attempt is then finished with that status. With
    ``finish=False`` the attempt is left in flight.
    """
    refs: dict[str, str] = {"trigger": seeded.trigger_ref}
    messages: list[object] = []
    status = "completed"
    last = "prepare"
    for stage in REVIEW_ORDER:
        call, result = call_stage(seeded, stage, refs)
        messages += [call, result]
        last = stage
        if result.status != "completed" or result.ref is None:
            status = result.status if result.status != "completed" else "failed"
            break
        refs[STAGE_OUTPUT[stage]] = result.ref
    if finish:
        status = "failed" if status == REFUSED else status
        closing = StageResult(seeded.run_id, last, None, status)
        messages += [closing, seeded.activities["github"].finish(closing)]
    return messages


@dataclass
class StartedWorkflow:
    review: ReviewWorkflowInput
    task_queue: str
    execution_timeout: timedelta


@dataclass
class FakeWorkflowClient:
    """A ``WorkflowClient`` that records calls; no Temporal server, no network.

    ``calls`` holds ``start:<id>``, ``is_running:<id>`` and ``cancel:<id>`` in order. ``running``
    is the set of ids that count as running: ``start_review`` adds one, ``cancel`` removes it. A
    started or known id raises ``DuplicateRun``. ``block`` (a ``threading.Event``), when set, makes
    ``start_review`` wait for it after ``entered`` is set, without blocking the event loop.
    """

    calls: list[str] = field(default_factory=lambda: list[str]())
    started: dict[str, StartedWorkflow] = field(
        default_factory=lambda: dict[str, StartedWorkflow]()
    )
    running: set[str] = field(default_factory=lambda: set[str]())
    entered: threading.Event = field(default_factory=threading.Event)
    block: threading.Event | None = None
    fail_start: bool = False

    async def start_review(
        self, review: ReviewWorkflowInput, *, task_queue: str, execution_timeout: timedelta
    ) -> None:
        self.calls.append(f"start:{review.run_id}")
        self.entered.set()
        if self.block is not None:
            await asyncio.to_thread(self.block.wait, 10.0)
        if review.run_id in self.started:
            raise DuplicateRun("a workflow with this run id was already started")
        if self.fail_start:
            raise ConnectionError("injected failure")
        self.started[review.run_id] = StartedWorkflow(review, task_queue, execution_timeout)
        self.running.add(review.run_id)

    async def cancel(self, workflow_id: str) -> None:
        self.calls.append(f"cancel:{workflow_id}")
        self.running.discard(workflow_id)

    async def is_running(self, workflow_id: str) -> bool:
        self.calls.append(f"is_running:{workflow_id}")
        return workflow_id in self.running
