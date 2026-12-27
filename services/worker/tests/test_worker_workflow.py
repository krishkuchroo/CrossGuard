"""The workflow module: what it imports, whether the SDK's sandbox accepts it, its constants.

None of this executes a workflow against a Temporal server; there is no server here. The
workflow's behaviour is tested in ``test_worker_workflow_driven.py``.
"""

from __future__ import annotations

import ast
import asyncio
import hashlib
import importlib
import subprocess
import sys
from pathlib import Path

import pytest
import temporalio.workflow as temporal_workflow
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
    ReviewWorkflowInput,
)
from crossguard_worker.workflow import (
    BODY_TIMEOUT,
    CLEANUP_RETRIES,
    EXECUTION_TIMEOUT,
    PRIORITIES,
    STAGE_RETRIES,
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
        "names = ('crossguard_pipeline', 'crossguard_api', 'httpx', 'psycopg', 'opentelemetry', "
        "'crossguard_ops')\n"
        "print(','.join(n for n in names if n in sys.modules))\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True, timeout=120
    )
    return {name for name in done.stdout.strip().split(",") if name}


def test_importing_the_workflow_loads_no_pipeline_http_database_or_telemetry_module() -> None:
    assert loaded_after_importing("crossguard_worker.workflow") == set()


def test_importing_the_activities_does_load_the_pipeline_and_the_telemetry() -> None:
    # positive control for the subprocess check above
    loaded = loaded_after_importing("crossguard_worker.activities")
    assert {"crossguard_pipeline", "opentelemetry", "crossguard_ops"} <= loaded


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


def test_a_review_that_has_begun_goes_before_one_that_has_not() -> None:
    keys = {name: priority.priority_key or 0 for name, priority in PRIORITIES.items()}
    assert set(keys) == set(ACTIVITY_QUEUES)
    assert all(1 <= key <= 5 for key in keys.values())  # what a server takes by default
    for queue in QUEUE_NAMES:
        steps = [keys[name] for name in REVIEW_ORDER if ACTIVITY_QUEUES[name] == queue]
        assert steps == sorted(steps, reverse=True)
    after_the_scan = ("manifest_checks", "triage", "gate")
    assert all(keys[name] < keys["scan"] for name in after_the_scan)
    assert keys["abort"] == keys["finish"] == 1


def test_the_timeouts_retries_and_timers_are_the_decided_constants() -> None:
    assert BODY_TIMEOUT.total_seconds() == 900
    assert EXECUTION_TIMEOUT.total_seconds() == 1020
    assert {key: value.total_seconds() for key, value in START_TO_CLOSE.items()} == {
        "github": 120,
        "scan": 600,
        "llm": 900,
        "sandbox": 780,
    }
    assert {name: policy.maximum_attempts for name, policy in STAGE_RETRIES.items()} == {
        "prepare": 3,
        "check_eligibility": 5,
        "scan": 5,
        "manifest_checks": 5,
        "triage": 5,
        "verify": 2,
        "corroborate": 2,
        "request_proof": 2,
        "propose_patch": 2,
        "verify_patch": 5,
        "gate": 5,
        "conclude": 5,
    }
    assert CLEANUP_RETRIES.maximum_attempts == 3
    for policy in (*STAGE_RETRIES.values(), CLEANUP_RETRIES):
        assert "ContentMismatch" in (policy.non_retryable_error_types or [])
