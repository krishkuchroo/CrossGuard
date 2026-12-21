"""The workflow module: what it imports, whether the SDK's sandbox accepts it, its constants.

None of this executes a workflow against a Temporal server; there is no server here. The run
tests call ``PRReviewWorkflow.run`` as an ordinary coroutine with ``execute_activity`` replaced
by a recording fake, so they check the workflow's own logic (order, queues, timeouts, the way
each exit path ends) and nothing about the SDK's scheduling, replay or cancellation delivery.
"""

from __future__ import annotations

import ast
import asyncio
import hashlib
import importlib
import subprocess
import sys
from collections.abc import Callable, Coroutine
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import temporalio.workflow as temporal_workflow
from temporalio import exceptions as temporal_exceptions
from temporalio.worker.workflow_sandbox import (
    RestrictedWorkflowAccessError,
    SandboxedWorkflowRunner,
)

import crossguard_worker.workflow as workflow_module
from crossguard_worker import activities as activities_module
from crossguard_worker import messages as messages_module
from crossguard_worker.messages import (
    ACTIVITY_QUEUES,
    QUEUE_NAMES,
    REVIEW_ORDER,
    STAGE_REFS,
    ReviewWorkflowInput,
    StageCall,
    StageResult,
)
from crossguard_worker.workflow import (
    BODY_TIMEOUT,
    EXECUTION_TIMEOUT,
    RETRY_POLICIES,
    START_TO_CLOSE,
    PRReviewWorkflow,
)

RUN_ID = "pr:example-org/acme-ledger:12:" + "a" * 40 + ":1"
TRIGGER = hashlib.sha256(b"trigger").hexdigest()
REVIEW = ReviewWorkflowInput(
    run_id=RUN_ID,
    repo="example-org/acme-ledger",
    repo_id=5001,
    pr_number=12,
    head_sha="a" * 40,
    attempt=1,
    entry="webhook",
    trigger_ref=TRIGGER,
)

WORKFLOW_IMPORTS = frozenset(
    {
        "__future__",
        "asyncio",
        "datetime",
        "temporalio.workflow",
        "temporalio.common",
        "temporalio.exceptions",
        "crossguard_worker.messages",
    }
)
MESSAGES_IMPORTS = frozenset({"__future__", "re", "dataclasses"})


def digest(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()


# ---------------------------------------------------------------- imports (AST)


def disallowed_imports(source: str, allowed: frozenset[str]) -> list[str]:
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found += [a.name for a in node.names if a.name not in allowed]
        elif isinstance(node, ast.ImportFrom):
            module = "." * node.level + (node.module or "")
            if module in allowed:
                continue
            found += [
                f"{module}.{a.name}" for a in node.names if f"{module}.{a.name}" not in allowed
            ]
    return found


def source_of(module: object) -> str:
    path = getattr(module, "__file__", None)
    assert isinstance(path, str)
    return Path(path).read_text(encoding="utf-8")


def test_the_workflow_module_imports_only_the_allowed_modules() -> None:
    assert disallowed_imports(source_of(workflow_module), WORKFLOW_IMPORTS) == []


def test_the_messages_module_imports_only_the_standard_library() -> None:
    assert disallowed_imports(source_of(messages_module), MESSAGES_IMPORTS) == []


def test_the_import_checker_rejects_the_activities_module_and_a_clock() -> None:
    # positive control: the checker is not vacuous
    rejected = disallowed_imports(source_of(activities_module), WORKFLOW_IMPORTS)
    assert "crossguard_pipeline" in " ".join(rejected)
    assert disallowed_imports("import time\nfrom os import path\n", WORKFLOW_IMPORTS) == [
        "time",
        "os.path",
    ]


def loaded_after_importing(module: str) -> set[str]:
    code = (
        "import sys\n"
        f"import {module}\n"
        "names = ('crossguard_pipeline', 'crossguard_api', 'httpx', 'psycopg')\n"
        "print(','.join(n for n in names if n in sys.modules))\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True, timeout=120
    )
    return {name for name in done.stdout.strip().split(",") if name}


def test_importing_the_workflow_loads_no_pipeline_http_or_database_module() -> None:
    assert loaded_after_importing("crossguard_worker.workflow") == set()


def test_importing_the_activities_does_load_the_pipeline() -> None:
    # positive control for the subprocess check above
    assert "crossguard_pipeline" in loaded_after_importing("crossguard_worker.activities")


# ---------------------------------------------------------------- the SDK's sandbox


def prepare_in_sandbox(cls: type) -> None:
    """The check the SDK runs when a ``Worker`` starts, without a client or a server."""

    async def prepare() -> None:
        # one private SDK call: the public route to this check needs a connected client
        definition = temporal_workflow._Definition.must_from_class(cls)  # pyright: ignore[reportPrivateUsage]
        SandboxedWorkflowRunner().prepare_workflow(definition)

    asyncio.run(prepare())


def test_the_workflow_definition_passes_the_sdk_sandbox_preparation() -> None:
    prepare_in_sandbox(PRReviewWorkflow)


def test_the_sandbox_preparation_rejects_a_workflow_that_reads_the_clock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # positive control: preparation does fail for a module that is not deterministic at import
    (tmp_path / "crossguard_clock_control.py").write_text(
        "import datetime\n"
        "from temporalio import workflow\n"
        "STAMP = datetime.datetime.now()\n"
        "@workflow.defn\n"
        "class Clocked:\n"
        "    @workflow.run\n"
        "    async def run(self) -> None:\n"
        "        return None\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(sys, "path", [str(tmp_path), *sys.path])
    control = importlib.import_module("crossguard_clock_control")

    monkeypatch.delitem(sys.modules, "crossguard_clock_control")

    with pytest.raises(RestrictedWorkflowAccessError):
        prepare_in_sandbox(vars(control)["Clocked"])


# ---------------------------------------------------------------- constants


def test_the_timeouts_retries_and_timers_are_the_decided_constants() -> None:
    assert BODY_TIMEOUT.total_seconds() == 900
    assert EXECUTION_TIMEOUT.total_seconds() == 1020
    assert {key: value.total_seconds() for key, value in START_TO_CLOSE.items()} == {
        "github": 120,
        "scan": 600,
        "llm": 900,
        "sandbox": 780,
    }
    assert RETRY_POLICIES["github"].maximum_attempts == 3
    assert RETRY_POLICIES["scan"].maximum_attempts == 3
    assert RETRY_POLICIES["llm"].maximum_attempts == 1
    assert RETRY_POLICIES["sandbox"].maximum_attempts == 1
    assert "ContentMismatch" in (RETRY_POLICIES["github"].non_retryable_error_types or [])


# ---------------------------------------------------------------- the workflow's own logic


class FakeActivities:
    """Replaces ``execute_activity``: records each call and answers like a healthy worker."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, object, dict[str, Any]]] = []
        self.behaviour: dict[str, Callable[[object], Coroutine[Any, Any, StageResult]]] = {}

    async def __call__(self, name: str, arg: object, **kwargs: Any) -> StageResult:
        self.calls.append((name, arg, kwargs))
        custom = self.behaviour.get(name)
        if custom is not None:
            return await custom(arg)
        if isinstance(arg, StageCall):
            return StageResult(arg.run_id, name, digest(name), "completed")
        assert isinstance(arg, StageResult)
        return StageResult(arg.run_id, name, None, arg.status)

    @property
    def names(self) -> list[str]:
        return [name for name, _, _ in self.calls]

    def arg(self, name: str) -> Any:
        return next(arg for call, arg, _ in self.calls if call == name)


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeActivities:
    activities = FakeActivities()
    monkeypatch.setattr(temporal_workflow, "execute_activity", activities)
    return activities


def run_workflow() -> StageResult:
    return asyncio.run(PRReviewWorkflow().run(REVIEW))


def test_a_healthy_run_calls_every_stage_in_order_then_finish_and_never_aborts(
    fake: FakeActivities,
) -> None:
    result = run_workflow()
    assert fake.names == [*REVIEW_ORDER, "finish"]
    assert result == StageResult(RUN_ID, "finish", digest("conclude"), "completed")
    finish = fake.arg("finish")
    assert (finish.stage, finish.status) == ("conclude", "completed")


def test_each_stage_runs_on_its_queue_with_the_refs_the_table_names(fake: FakeActivities) -> None:
    run_workflow()
    for name, arg, kwargs in fake.calls:
        queue = ACTIVITY_QUEUES[name]
        assert kwargs["task_queue"] == QUEUE_NAMES[queue]
        assert kwargs["start_to_close_timeout"] == START_TO_CLOSE[queue]
        assert kwargs["retry_policy"] is RETRY_POLICIES[queue]
        if name in REVIEW_ORDER:
            assert isinstance(arg, StageCall)
            assert set(arg.refs) == set(STAGE_REFS[name])
            assert arg.run_id == RUN_ID
    assert fake.arg("prepare").refs == {"trigger": TRIGGER}


def test_every_stage_activity_waits_for_its_cancellation_to_complete(fake: FakeActivities) -> None:
    run_workflow()
    wait = temporal_workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED
    stage_calls = [kwargs for name, _, kwargs in fake.calls if name in REVIEW_ORDER]
    assert len(stage_calls) == len(REVIEW_ORDER)
    assert all(kwargs["cancellation_type"] is wait for kwargs in stage_calls)


def test_an_activity_failure_aborts_then_finishes_naming_the_stage(fake: FakeActivities) -> None:
    async def boom(arg: object) -> StageResult:
        del arg
        raise RuntimeError("injected")

    fake.behaviour["verify"] = boom
    result = run_workflow()
    assert fake.names == [*REVIEW_ORDER[: REVIEW_ORDER.index("verify") + 1], "abort", "finish"]
    abort = fake.arg("abort")
    assert (abort.stage, abort.status, abort.ref) == ("verify", "failed", digest("prepare"))
    assert fake.arg("finish") == abort
    assert result.status == "failed"


def test_a_failed_abort_does_not_stop_finish(fake: FakeActivities) -> None:
    async def boom(arg: object) -> StageResult:
        del arg
        raise RuntimeError("injected")

    fake.behaviour["scan"] = boom
    fake.behaviour["abort"] = boom
    result = run_workflow()
    assert fake.names[-2:] == ["abort", "finish"]
    assert result.status == "failed"


def test_a_stage_that_reports_a_newer_attempt_ends_the_run_superseded(fake: FakeActivities) -> None:
    async def gone(arg: object) -> StageResult:
        assert isinstance(arg, StageCall)
        return StageResult(arg.run_id, arg.stage, None, "superseded")

    fake.behaviour["triage"] = gone
    result = run_workflow()
    assert fake.names[-2:] == ["abort", "finish"]
    assert fake.arg("abort").status == "superseded"
    assert result.status == "superseded"


def test_an_answer_for_another_stage_or_without_a_digest_fails_the_run(
    fake: FakeActivities,
) -> None:
    async def wrong_stage(arg: object) -> StageResult:
        assert isinstance(arg, StageCall)
        return StageResult(arg.run_id, "gate", digest("x"), "completed")

    fake.behaviour["scan"] = wrong_stage
    assert run_workflow().status == "failed"

    async def not_a_digest(arg: object) -> StageResult:
        assert isinstance(arg, StageCall)
        return StageResult(arg.run_id, arg.stage, "not-a-digest", "completed")

    fake.calls.clear()
    fake.behaviour["scan"] = not_a_digest
    assert run_workflow().status == "failed"
    assert fake.names[-2:] == ["abort", "finish"]


def test_a_cancelled_activity_error_ends_the_run_superseded(fake: FakeActivities) -> None:
    async def cancelled(arg: object) -> StageResult:
        del arg
        raise temporal_exceptions.CancelledError("cancelled")

    fake.behaviour["manifest_checks"] = cancelled
    assert run_workflow().status == "superseded"
    assert fake.arg("abort").status == "superseded"


def test_cancelling_the_workflow_task_runs_abort_and_finish_superseded(
    fake: FakeActivities,
) -> None:
    async def scenario() -> StageResult:
        started = asyncio.Event()
        never = asyncio.Event()

        async def waiting(arg: object) -> StageResult:
            del arg
            started.set()
            await never.wait()
            raise AssertionError("unreachable")

        fake.behaviour["scan"] = waiting
        task = asyncio.ensure_future(PRReviewWorkflow().run(REVIEW))
        await started.wait()
        task.cancel()
        return await task

    result = asyncio.run(scenario())
    assert fake.names[-2:] == ["abort", "finish"]
    assert fake.arg("abort").status == "superseded"
    assert fake.arg("abort").stage == "scan"
    assert result.status == "superseded"


def test_the_body_timer_ends_the_run_timed_out(
    fake: FakeActivities, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(workflow_module, "BODY_TIMEOUT", timedelta(milliseconds=50))

    async def slow(arg: object) -> StageResult:
        del arg
        await asyncio.sleep(5)
        raise AssertionError("unreachable")

    fake.behaviour["verify"] = slow
    result = run_workflow()
    assert fake.names[-2:] == ["abort", "finish"]
    assert (fake.arg("abort").stage, fake.arg("abort").status) == ("verify", "timed_out")
    assert result.status == "timed_out"
