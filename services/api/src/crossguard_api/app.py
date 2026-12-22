"""The webhook receiver: ``POST /webhooks/github`` and ``GET /healthz``.

Checks run in a fixed order and nothing is parsed, recorded or logged from a request before its
signature has passed: body size cap, signature, delivery and event headers, JSON object,
de-duplication, allowlist, routing. Log lines carry the event name, delivery id, repository id,
run id and status; never a body, a header value or a secret.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Final, cast

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from crossguard_ops import names
from crossguard_ops.telemetry import ReviewIds, Telemetry, build_telemetry
from crossguard_pipeline import ServiceAllowlist

from .events import Ignored, Trigger, route_event
from .signature import verify_signature
from .state import StateStore

_LOG = logging.getLogger("crossguard_api")

_DELIVERY_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_KNOWN_EVENTS: Final = frozenset({"pull_request", "check_run", "issue_comment", "ping"})


@dataclass(frozen=True)
class AppDeps:
    webhook_secret: bytes = field(repr=False)
    max_payload_bytes: int
    allowlist: ServiceAllowlist
    state: StateStore
    submit: Callable[[Trigger], str]
    lifespan: Callable[[FastAPI], AbstractAsyncContextManager[None]] | None = None
    telemetry: Telemetry = field(
        default_factory=lambda: build_telemetry("crossguard-api", None), repr=False
    )


@dataclass
class _Delivery:
    """What the telemetry says of one delivery: words from closed lists and our own run id."""

    event: str = "unknown"
    outcome: str = "failed"
    run_id: str | None = None


def _reply(status_code: int, body: dict[str, str]) -> JSONResponse:
    return JSONResponse(body, status_code=status_code)


def _error(status_code: int, reason: str) -> JSONResponse:
    return _reply(status_code, {"status": "error", "reason": reason})


async def _read_body(request: Request, cap: int) -> bytes | JSONResponse:
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            size = int(declared)
        except ValueError:
            return _error(400, "bad_content_length")
        if size < 0:
            return _error(400, "bad_content_length")
        if size > cap:
            return _error(413, "payload_too_large")
    received = bytearray()
    async for chunk in request.stream():
        received.extend(chunk)
        if len(received) > cap:
            return _error(413, "payload_too_large")
    return bytes(received)


def _id_of(payload: dict[str, object], key: str) -> int | None:
    section = payload.get(key)
    if not isinstance(section, dict):
        return None
    value = cast("dict[str, object]", section).get("id")
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def create_app(deps: AppDeps) -> FastAPI:
    app = FastAPI(
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=deps.lifespan,
    )

    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    async def github_webhook(request: Request) -> JSONResponse:
        """The answer of ``receive``, with its metric and, when accepted, its span."""
        arrived = datetime.now(UTC)
        seen = _Delivery()
        try:
            reply = await receive(request, seen)
            if 400 <= reply.status_code < 500:
                seen.outcome = "refused"
            return reply
        finally:
            deps.telemetry.add(
                names.WEBHOOKS,
                1,
                {"crossguard.event": seen.event, "crossguard.webhook.outcome": seen.outcome},
            )
            ids = None if seen.run_id is None else ReviewIds.from_run_id(seen.run_id)
            if ids is not None:
                deps.telemetry.write(
                    ids,
                    names.WEBHOOK_SPAN,
                    started=arrived,
                    attributes={"crossguard.event": seen.event},
                )

    async def receive(request: Request, seen: _Delivery) -> JSONResponse:
        body = await _read_body(request, deps.max_payload_bytes)
        if isinstance(body, JSONResponse):
            return body
        if not verify_signature(
            deps.webhook_secret, body, request.headers.get("x-hub-signature-256")
        ):
            return _error(401, "bad_signature")
        delivery_id = request.headers.get("x-github-delivery")
        event = request.headers.get("x-github-event")
        if event:
            seen.event = event if event in _KNOWN_EVENTS else "other"
        if (
            delivery_id is None
            or event is None
            or not event
            or _DELIVERY_ID.fullmatch(delivery_id) is None
        ):
            return _error(400, "missing_headers")
        try:
            payload: object = json.loads(body)
        except ValueError:
            return _error(400, "bad_json")
        if not isinstance(payload, dict):
            return _error(400, "bad_json")
        document = cast("dict[str, object]", payload)
        if not deps.state.record_delivery(delivery_id):
            _LOG.info("webhook duplicate delivery=%s", delivery_id)
            seen.outcome = "duplicate"
            return _reply(200, {"status": "duplicate"})
        installation_id = _id_of(document, "installation")
        repository_id = _id_of(document, "repository")
        if (
            installation_id is None
            or repository_id is None
            or installation_id not in deps.allowlist.installation_ids
            or repository_id not in deps.allowlist.repository_ids
        ):
            _LOG.info("webhook ignored delivery=%s reason=not_allowlisted", delivery_id)
            seen.outcome = "ignored"
            return _reply(200, {"status": "ignored", "reason": "not_allowlisted"})
        routed = route_event(event, document)
        if isinstance(routed, Ignored):
            _LOG.info(
                "webhook ignored delivery=%s repository=%d reason=%s",
                delivery_id,
                repository_id,
                routed.reason,
            )
            seen.outcome = "ignored"
            return _reply(200, {"status": "ignored", "reason": routed.reason})
        try:
            run_id = await asyncio.to_thread(deps.submit, routed)
        except Exception as exc:
            _LOG.error(
                "webhook submit failed delivery=%s repository=%d error=%s",
                delivery_id,
                repository_id,
                type(exc).__name__,
            )
            return _error(503, "submit_failed")
        _LOG.info(
            "webhook accepted delivery=%s repository=%d run=%s", delivery_id, repository_id, run_id
        )
        seen.outcome, seen.run_id = "accepted", run_id
        return _reply(202, {"status": "accepted", "run_id": run_id})

    app.add_api_route("/healthz", healthz, methods=["GET"], include_in_schema=False)
    app.add_api_route("/webhooks/github", github_webhook, methods=["POST"], include_in_schema=False)
    return app
