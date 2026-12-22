"""Send signed webhooks to the service and measure until every review has ended or is overdue.

Before anything is signed the run checks that the service's GitHub is the fake: the address in
the service's own configuration must be local, must answer as the fake, and must already have been
asked by the service. Only then is the webhook secret read.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import platform
import time
import uuid
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Literal, cast

import httpx

from crossguard_api.config import ServiceConfig
from crossguard_api.signature import sign
from crossguard_preflight.machine import available_memory

from .addresses import address_problem
from .fake_github import SERVICE_NAME
from .report import Machine, Measurement, Outcomes, TemporalMeasurement

BURST_AT_ONCE: Final = 16
POLL_SECONDS: Final = 0.2
ASKED_WITHIN: Final = 10.0
"""The reconciler of the API asks GitHub when it starts."""
ANSWER_SECONDS: Final = 30.0
NO_RESULT: Final = frozenset({"cancelled", "timed_out"})
GAVE_UP: Final = ("CrossGuard could not", "CrossGuard cannot", "CrossGuard stopped")
"""How the service's own summaries begin when no pipeline result was published."""


class RunRefused(Exception):
    """The run does not begin; the message says what is missing."""


@dataclass(frozen=True)
class Options:
    api_url: str
    count: int
    rate: float | None
    """Webhooks per second, or ``None`` for a burst."""
    deadline: float
    commit: str
    workers: dict[str, int]
    stub_delay: float | None
    note: str = ""


@dataclass(frozen=True)
class Delivery:
    head_sha: str
    sent_at: float
    answer_seconds: float
    status: int | None
    """``None`` when there was no answer."""
    reason: str
    run_id: str | None
    """Set when the webhook was accepted."""


@dataclass(frozen=True)
class Ending:
    kind: Literal["finished", "without_result", "unfinished"]
    conclusion: str = ""
    created_after: float | None = None
    completed_after: float | None = None
    other_attempt: bool = False
    gave_up: bool = False


def ending_of(
    delivery: Delivery, runs: Sequence[dict[str, Any]], deadline: float
) -> tuple[Ending, bool]:
    """How the review of ``delivery`` ended given the Check Runs on its head, and whether that
    is final.

    A Check Run counts only if it was completed within ``deadline`` seconds of the webhook.
    """
    own = [run for run in runs if run["external_id"] == delivery.run_id]
    others = [run for run in runs if run["external_id"] != delivery.run_id]
    created = min((run["created_at"] - delivery.sent_at for run in own), default=None)
    ended = [
        run
        for run in (*own, *others)
        if run["status"] == "completed" and run["completed_at"] - delivery.sent_at <= deadline
    ]

    def ending(kind: Literal["finished", "without_result"], run: dict[str, Any]) -> Ending:
        return Ending(
            kind,
            str(run["conclusion"]),
            created,
            run["completed_at"] - delivery.sent_at,
            other_attempt=run["external_id"] != delivery.run_id,
            gave_up=str(run["summary"]).startswith(GAVE_UP),
        )

    result = next((run for run in ended if run["conclusion"] not in NO_RESULT), None)
    if result is not None:
        return ending("finished", result), True
    if ended:
        waiting = any(run["status"] != "completed" for run in runs)
        return ending("without_result", ended[0]), not waiting
    return Ending("unfinished", created_after=created), False


class Session:
    """One run: the HTTP client, the two addresses, and the questions to the fake."""

    def __init__(self, http: httpx.AsyncClient, fake_url: str, api_url: str) -> None:
        self._http = http
        self._fake = f"{fake_url.rstrip('/')}/_fake"
        self._webhooks = f"{api_url.rstrip('/')}/webhooks/github"

    async def ask(self, path: str) -> Any:
        return (await self._http.get(f"{self._fake}/{path}")).raise_for_status().json()

    async def identity(self) -> dict[str, Any]:
        """The fake's identity; ``RunRefused`` if something else answers."""
        try:
            found: object = await self.ask("identity")
        except (httpx.HTTPError, ValueError):
            found = None
        said = cast("dict[str, Any]", found) if isinstance(found, dict) else {}
        if said.get("service") != SERVICE_NAME:
            raise RunRefused("github_api_url does not answer as the fake GitHub: start it first")
        return said

    async def clock_difference(self) -> float:
        before = time.time()
        now = float((await self.identity())["now"])
        return now - (before + time.time()) / 2

    async def deliver(self, pull: dict[str, Any], secret: bytes) -> Delivery:
        opened = {
            "repo": pull["repository"]["full_name"],
            "number": pull["pull_request"]["number"],
        }
        (await self._http.post(f"{self._fake}/open", json=opened)).raise_for_status()
        body = json.dumps(
            {
                "action": "opened",
                "number": opened["number"],
                "pull_request": pull["pull_request"],
                "repository": pull["repository"],
                "installation": pull["installation"],
            }
        ).encode()
        headers = {
            "Content-Type": "application/json",
            "X-Hub-Signature-256": sign(secret, body),
            "X-GitHub-Delivery": str(uuid.uuid4()),
            "X-GitHub-Event": "pull_request",
        }
        sent_at, begun = time.time(), time.perf_counter()
        status: int | None = None
        said: dict[str, Any] = {}
        reason = "no answer"
        try:
            answer = await self._http.post(self._webhooks, content=body, headers=headers)
            status, reason = answer.status_code, "unreadable answer"
            parsed: object = answer.json()
            if isinstance(parsed, dict):
                said = cast("dict[str, Any]", parsed)
                reason = str(said.get("reason", said.get("status", reason)))[:80]
        except (httpx.HTTPError, ValueError):
            pass
        run_id = said.get("run_id") if status == 202 else None
        return Delivery(
            head_sha=pull["pull_request"]["head"]["sha"],
            sent_at=sent_at,
            answer_seconds=time.perf_counter() - begun,
            status=status,
            reason=reason,
            run_id=run_id if isinstance(run_id, str) else None,
        )


async def _send_all(
    session: Session, pulls: Sequence[dict[str, Any]], secret: bytes, rate: float | None
) -> list[Delivery]:
    if rate is None:
        turn = asyncio.Semaphore(BURST_AT_ONCE)

        async def in_turn(pull: dict[str, Any]) -> Delivery:
            async with turn:
                return await session.deliver(pull, secret)

        return list(await asyncio.gather(*(in_turn(pull) for pull in pulls)))
    begun = time.monotonic()
    tasks: list[asyncio.Task[Delivery]] = []
    for index, pull in enumerate(pulls):
        # by the clock, so that a slow answer does not lower the rate
        await asyncio.sleep(max(0.0, begun + index / rate - time.monotonic()))
        tasks.append(asyncio.create_task(session.deliver(pull, secret)))
    return list(await asyncio.gather(*tasks))


async def _wait(session: Session, accepted: Sequence[Delivery], deadline: float) -> list[Ending]:
    last = max((delivery.sent_at for delivery in accepted), default=0.0)
    while True:
        now = time.time()
        by_head: dict[str, list[dict[str, Any]]] = {}
        for run in cast("list[dict[str, Any]]", await session.ask("check-runs")):
            by_head.setdefault(run["head_sha"], []).append(run)
        found = [ending_of(d, by_head.get(d.head_sha, ()), deadline) for d in accepted]
        if all(final for _, final in found) or now > last + deadline:
            return [ending for ending, _ in found]
        await asyncio.sleep(POLL_SECONDS)


async def _check_target(session: Session, config: ServiceConfig) -> dict[str, Any]:
    until = time.monotonic() + ASKED_WITHIN
    while True:
        said = await session.identity()
        if said.get("app_id") != config.app_id:
            raise RunRefused("app_id in the configuration is not the fake GitHub's --app-id")
        if sum(said["requests"].values()) > 0:
            return said
        if time.monotonic() > until:
            raise RunRefused(
                "the service has not asked the fake GitHub for anything: it must run with this "
                "configuration, and be started after the fake"
            )
        await asyncio.sleep(POLL_SECONDS)


def _secret(config: ServiceConfig) -> bytes:
    try:
        value = config.webhook_secret_file.read_bytes().strip()
    except OSError:
        value = b""
    if not value:
        raise RunRefused("webhook_secret_file cannot be read or is empty")
    return value


def _total_memory() -> int | None:
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (OSError, ValueError):
        return None


async def measure(config: ServiceConfig, options: Options) -> Measurement:
    """Send ``options.count`` webhooks and measure. ``RunRefused`` before the first one."""
    for name, url in (("github_api_url", config.github_api_url), ("--api-url", options.api_url)):
        problem = address_problem(url)
        if problem is not None:
            raise RunRefused(f"{name} {problem}")
    # no proxy variable is obeyed: a proxy would be one more place the webhooks go
    async with httpx.AsyncClient(timeout=ANSWER_SECONDS, trust_env=False) as http:
        session = Session(http, config.github_api_url, options.api_url)
        at_start = await _check_target(session, config)
        everything = cast("list[dict[str, Any]]", await session.ask("pulls"))
        unused = [pull for pull in everything if not pull["opened"]]
        if len(unused) < options.count:
            raise RunRefused(
                f"the fake GitHub has {len(unused)} pull requests left that were never opened: "
                "restart it with more --pulls and another --seed, then restart the service"
            )
        watch = client = None
        if config.driver == "temporal":
            from crossguard_worker.serving import connect_client

            from .temporal_stats import BacklogWatch

            try:
                client = await connect_client(config.temporal_address, config.temporal_namespace)
            except Exception:
                raise RunRefused("temporal_address cannot be reached") from None
            watch = BacklogWatch(client)
        secret = _secret(config)
        machine = Machine(
            platform=platform.platform(),
            processors=os.cpu_count(),
            memory_bytes=_total_memory(),
            memory_available_bytes=available_memory(),
        )
        model_calls = int((await session.ask("model-calls"))["count"])
        clock_before = await session.clock_difference()
        started_at = datetime.now(UTC)
        sampling = None if watch is None else asyncio.create_task(watch.run())
        try:
            sent = await _send_all(session, unused[: options.count], secret, options.rate)
            accepted = [delivery for delivery in sent if delivery.run_id is not None]
            endings = await _wait(session, accepted, options.deadline)
        finally:
            if sampling is not None:
                sampling.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await sampling
        temporal: TemporalMeasurement | None = None
        if watch is not None and client is not None:
            from .temporal_stats import read_histories

            run_ids = [d.run_id for d in accepted if d.run_id is not None]
            waits, left_out, unread = await read_histories(client, run_ids)
            temporal = TemporalMeasurement(
                backlog={queue: tuple(samples) for queue, samples in watch.samples.items()},
                backlog_missed=watch.missed,
                schedule_to_start={queue: tuple(values) for queue, values in waits.items()},
                retried_left_out=left_out,
                histories_unread=unread,
            )
        clock_after = await session.clock_difference()
        at_end = await session.identity()
        model_calls = int((await session.ask("model-calls"))["count"]) - model_calls

    finished = [
        (delivery, ending)
        for delivery, ending in zip(accepted, endings, strict=True)
        if ending.kind == "finished"
    ]
    refused = [d for d in sent if d.run_id is None and d.status is not None]
    last_conclusion = max((d.sent_at + (e.completed_after or 0) for d, e in finished), default=None)
    return Measurement(
        started_at=started_at,
        commit=options.commit,
        note=options.note,
        n=options.count,
        arrival="burst" if options.rate is None else "rate",
        rate=options.rate,
        deadline=options.deadline,
        driver=config.driver,
        machine=machine,
        workers=options.workers,
        stub_delay=options.stub_delay,
        model_calls=model_calls,
        clock_difference=(clock_before, clock_after),
        outcomes=Outcomes(
            finished=dict(Counter(ending.conclusion for _, ending in finished)),
            without_result=dict(
                Counter(e.conclusion for e in endings if e.kind == "without_result")
            ),
            unfinished=tuple(
                delivery.run_id or ""
                for delivery, ending in zip(accepted, endings, strict=True)
                if ending.kind == "unfinished"
            ),
            refused=dict(Counter(f"{d.status} {d.reason}" for d in refused)),
            unanswered=sum(d.status is None for d in sent),
        ),
        ended_by_service=sum(ending.gave_up for _, ending in finished),
        finished_by_other_attempt=sum(ending.other_attempt for _, ending in finished),
        window_seconds=None
        if last_conclusion is None
        else last_conclusion - min(delivery.sent_at for delivery in sent),
        answer_seconds=tuple(d.answer_seconds for d in sent if d.status is not None),
        check_run_seconds=tuple(e.created_after for e in endings if e.created_after is not None),
        conclusion_seconds=tuple(e.completed_after or 0.0 for _, e in finished),
        github_requests=sum(at_end["requests"].values()) - sum(at_start["requests"].values()),
        unknown_github_paths=at_end["unknown"] - at_start["unknown"],
        temporal=temporal,
    )
