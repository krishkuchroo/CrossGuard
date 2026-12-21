"""The sandbox launcher: an authenticated HTTP API over two fixed container operations.

The launcher is the only holder of the Docker socket, which is a privileged capability and a
stated trade-off. A caller can ask for exactly two things: build an image from two source trees
(``POST /v1/build``) and run a previously built image once with a job on standard input
(``POST /v1/run``). No request field reaches a Docker flag, an image name, a tag, a mount, an
environment variable, a command or a Dockerfile line; the argument lists come from
``runtime.run_argv`` and ``runtime.build_argv`` and the Dockerfile from
``dockerfile.render_dockerfile``.

Every ``/v1`` route checks the bearer token first, in constant time, before it reads a body. The
bearer token and the archive validation in ``buildspec.py`` are the boundary. The build runs with
network access, installs dependencies and holds no secret; it runs only for pull requests the
pipeline found eligible. ``GET /healthz`` needs no token and says only that the process is up.

Logs carry the route, the status, a reason code, the image id and the exit code. Job text, tar
contents, tokens, container output and build output never reach a log line, an exception message
or an error body. Nothing here is described as secure.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final, Literal

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError

from .buildspec import BuildContextError, assemble_context
from .config import RunLimits
from .dockerfile import DEFAULT_BASE_IMAGE
from .runtime import IMAGE_ID, ContainerRuntime

_LOG = logging.getLogger("crossguard_sandbox.launcher")

MAX_JOB_BYTES: Final = 4 * 1024 * 1024
MAX_RUN_BODY_BYTES: Final = MAX_JOB_BYTES + 4096
_TAR_TYPE: Final = "application/x-tar"


class BuiltImages:
    """The image ids this launcher built since it started; ``/v1/run`` accepts only these."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ids: set[str] = set()

    def add(self, image_id: str) -> None:
        with self._lock:
            self._ids.add(image_id)

    def __contains__(self, image_id: object) -> bool:
        with self._lock:
            return image_id in self._ids


class Slots:
    """A counter of in-flight requests shared by build and run; ``try_acquire`` never blocks."""

    def __init__(self, limit: int) -> None:
        if limit < 1:
            raise ValueError("limit must be at least 1")
        self._limit = limit
        self._used = 0
        self._lock = threading.Lock()

    def try_acquire(self) -> bool:
        with self._lock:
            if self._used >= self._limit:
                return False
            self._used += 1
            return True

    def release(self) -> None:
        with self._lock:
            if self._used > 0:
                self._used -= 1


def _new_tag() -> str:
    return f"crossguard-target:{secrets.token_hex(16)}"


@dataclass(frozen=True)
class LauncherDeps:
    token: bytes = field(repr=False)
    runtime: ContainerRuntime
    limits: RunLimits
    internal_network: str | None = None
    max_context_bytes: int = 209_715_200
    base_image: str = DEFAULT_BASE_IMAGE
    slots: Slots = field(default_factory=lambda: Slots(1))
    built: BuiltImages = field(default_factory=BuiltImages)
    new_tag: Callable[[], str] = _new_tag


class RunRequest(BaseModel):
    """The body of ``POST /v1/run``. Anything not listed here is refused."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    image_id: str = Field(pattern=IMAGE_ID.pattern)
    job: dict[str, JsonValue]
    timeout_seconds: int | None = Field(default=None, ge=1)
    network: Literal["none", "internal"] = "none"


def _error(status_code: int, reason: str) -> JSONResponse:
    return JSONResponse({"status": "error", "reason": reason}, status_code=status_code)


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


def _authorised(request: Request, token: bytes) -> bool:
    header = request.headers.get("authorization")
    if header is None or not header.startswith("Bearer "):
        return False
    presented = header.removeprefix("Bearer ").encode("utf-8", errors="replace")
    return hmac.compare_digest(presented, token)


def _log(route: str, status: int, reason: str, **fields: object) -> None:
    extra = "".join(f" {key}={value}" for key, value in fields.items())
    _LOG.info("route=%s status=%d reason=%s%s", route, status, reason, extra)


def create_launcher_app(deps: LauncherDeps) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    async def build(request: Request) -> JSONResponse:
        if not _authorised(request, deps.token):
            _log("build", 401, "unauthorized")
            return _error(401, "unauthorized")
        if not deps.slots.try_acquire():
            _log("build", 429, "busy")
            return _error(429, "busy")
        try:
            content_type = request.headers.get("content-type", "").split(";", 1)[0].strip()
            if content_type.lower() != _TAR_TYPE:
                _log("build", 415, "unsupported_media_type")
                return _error(415, "unsupported_media_type")
            body = await _read_body(request, deps.max_context_bytes)
            if isinstance(body, JSONResponse):
                _log("build", body.status_code, "body_refused")
                return body
            try:
                context = await asyncio.to_thread(
                    assemble_context,
                    body,
                    base_image=deps.base_image,
                    max_bytes=deps.max_context_bytes,
                )
            except BuildContextError as exc:
                _log("build", 400, exc.reason)
                return _error(400, "bad_context")
            try:
                image_id = await asyncio.to_thread(deps.runtime.build, context, tag=deps.new_tag())
            except Exception as exc:
                _log("build", 502, "build_failed", error=type(exc).__name__)
                return _error(502, "build_failed")
            if IMAGE_ID.fullmatch(image_id) is None:
                _log("build", 502, "build_failed", error="bad_image_id")
                return _error(502, "build_failed")
            deps.built.add(image_id)
            _log("build", 200, "built", image_id=image_id)
            return JSONResponse({"image_id": image_id})
        finally:
            deps.slots.release()

    async def run(request: Request) -> JSONResponse:
        if not _authorised(request, deps.token):
            _log("run", 401, "unauthorized")
            return _error(401, "unauthorized")
        if not deps.slots.try_acquire():
            _log("run", 429, "busy")
            return _error(429, "busy")
        try:
            body = await _read_body(request, MAX_RUN_BODY_BYTES)
            if isinstance(body, JSONResponse):
                _log("run", body.status_code, "body_refused")
                return body
            try:
                parsed = RunRequest.model_validate_json(body)
            except ValidationError:
                _log("run", 400, "bad_request")
                return _error(400, "bad_request")
            if parsed.image_id not in deps.built:
                _log("run", 400, "unknown_image")
                return _error(400, "unknown_image")
            if parsed.network == "internal":
                if deps.internal_network is None:
                    _log("run", 400, "no_internal_network")
                    return _error(400, "no_internal_network")
                network = deps.internal_network
            else:
                network = "none"
            job_bytes = json.dumps(parsed.job, separators=(",", ":")).encode("ascii")
            if len(job_bytes) > MAX_JOB_BYTES:
                _log("run", 413, "payload_too_large")
                return _error(413, "payload_too_large")
            timeout = deps.limits.timeout_seconds
            if parsed.timeout_seconds is not None:
                timeout = min(parsed.timeout_seconds, timeout)
            phase = min(deps.limits.phase_timeout_seconds, max(1, timeout // 4))
            limits = deps.limits.model_copy(
                update={"timeout_seconds": timeout, "phase_timeout_seconds": phase}
            )
            # The runner's per-command limit is the launcher's, never the request's.
            job = {**parsed.job, "phase_timeout_seconds": phase}
            stdin = json.dumps(job, separators=(",", ":")).encode("ascii")
            try:
                output = await asyncio.to_thread(
                    deps.runtime.run,
                    parsed.image_id,
                    stdin=stdin,
                    network=network,
                    limits=limits,
                )
            except Exception as exc:
                _log("run", 502, "run_failed", image_id=parsed.image_id, error=type(exc).__name__)
                return _error(502, "run_failed")
            _log(
                "run",
                200,
                "ran",
                image_id=parsed.image_id,
                exit_code=output.exit_code,
                timed_out=output.timed_out,
            )
            return JSONResponse(
                {
                    "exit_code": output.exit_code,
                    "timed_out": output.timed_out,
                    "stdout": output.stdout.decode("utf-8", errors="replace"),
                }
            )
        finally:
            deps.slots.release()

    app.add_api_route("/healthz", healthz, methods=["GET"], include_in_schema=False)
    app.add_api_route("/v1/build", build, methods=["POST"], include_in_schema=False)
    app.add_api_route("/v1/run", run, methods=["POST"], include_in_schema=False)
    return app
