"""How the github queue's worker is built inside ``crossguard serve``, without a server.

``Worker`` and ``connect_client`` are replaced by recording fakes, so these tests show which
arguments the worker would be built with, not that a real worker accepts them.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path
from typing import Any, ClassVar, cast

import pytest

from crossguard_api.config import ConfigError
from crossguard_api.db import SqliteDatabase
from crossguard_worker import codec
from crossguard_worker import submitter as submitter_module
from crossguard_worker.messages import QUEUE_NAMES, StageCall
from crossguard_worker.serving import SizedExecutor, worker_options
from crossguard_worker.submitter import build_temporal_submitter
from crossguard_worker.testing import seeded_review
from crossguard_worker.workflow import PRReviewWorkflow


class RecordingWorker:
    built: ClassVar[list[RecordingWorker]] = []

    def __init__(self, client: object, **kwargs: Any) -> None:
        self.client = client
        self.kwargs = kwargs
        self.stopped = asyncio.Event()
        self.shutdowns = 0
        RecordingWorker.built.append(self)

    async def run(self) -> None:
        await self.stopped.wait()

    async def shutdown(self) -> None:
        self.shutdowns += 1
        self.stopped.set()


@pytest.fixture(autouse=True)
def reset_recording() -> None:
    RecordingWorker.built = []


def test_worker_options_size_the_pool_and_the_concurrency_limit_from_one_number() -> None:
    options = worker_options([print], 5)
    assert options["activity_executor"].size == options["max_concurrent_activities"] == 5
    options["activity_executor"].shutdown()
    with pytest.raises(ValueError, match="at least one"):
        SizedExecutor(0)


def test_the_github_queue_worker_matches_its_pool_and_holds_a_live_attempt_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seeded = seeded_review(tmp_path, marker="marker-77aa10")
    sentinel = object()

    async def connect(address: str, namespace: str) -> object:
        assert (address, namespace) == ("127.0.0.1:7233", "default")
        return sentinel

    monkeypatch.setattr(submitter_module, "connect_client", connect)
    monkeypatch.setattr(submitter_module, "Worker", RecordingWorker)
    config = seeded.config
    submitter = build_temporal_submitter(
        config,
        seeded.github,
        seeded.state,
        seeded.sink,
        SqliteDatabase(tmp_path / "state.db"),
    )
    try:
        (worker,) = RecordingWorker.built
        kwargs = worker.kwargs
        assert worker.client is sentinel
        assert kwargs["task_queue"] == QUEUE_NAMES["github"]
        assert kwargs["workflows"] == [PRReviewWorkflow]
        # amendment 3: as many concurrent activities as threads to run them
        assert kwargs["max_concurrent_activities"] == kwargs["activity_executor"].size
        assert kwargs["max_concurrent_activities"] == config.max_concurrent_runs + 2
        # amendment 6: a stage activity on this queue sees the live attempt and does not fail
        activities: list[Callable[..., Any]] = kwargs["activities"]
        prepare = next(a for a in activities if a.__name__ == "prepare")
        deps = cast("Any", prepare).__self__.deps
        ref = deps.store.put("pr", codec.dump("pr", seeded.pr))
        result = prepare(StageCall(seeded.run_id, "prepare", {"trigger": ref}))
        assert result.status == "completed"
        assert len(seeded.github.in_progress) == 1
    finally:
        submitter.shutdown(supersede_running=True)
    assert worker.shutdowns == 1


def test_a_server_that_cannot_be_reached_is_a_config_error_naming_the_address(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seeded = seeded_review(tmp_path, marker="marker-77aa10")

    async def refuse(address: str, namespace: str) -> object:
        raise OSError(f"connection refused {address} {namespace} secret-detail")

    monkeypatch.setattr(submitter_module, "connect_client", refuse)
    monkeypatch.setattr(submitter_module, "Worker", RecordingWorker)
    with pytest.raises(ConfigError, match=r"127\.0\.0\.1:7233") as caught:
        build_temporal_submitter(
            seeded.config,
            seeded.github,
            seeded.state,
            seeded.sink,
            SqliteDatabase(tmp_path / "state.db"),
        )
    assert "secret-detail" not in str(caught.value)
    assert caught.value.__cause__ is None
    assert RecordingWorker.built == []
