"""The one HTTP call the providers make: a JSON body posted, a JSON object read back.

``Transport`` is the seam: ``(url, headers, body, timeout_s) -> (status, body)``.
It returns the status and the body for any HTTP status and raises
``TimeoutError``, or another ``OSError``, when no reply came. Tests inject one;
``default_transport`` is the real one.

``default_transport`` is built on ``http.client``, the layer under
``urllib.request``, for three properties it has by construction: it follows no
redirect (a 3xx is returned as a status like any other, so a header with a key
is never sent to a second address), it reads no proxy setting from the
environment, and it hands out the socket, so one timer can end a call at its
total timeout even when the peer keeps sending a byte now and then. It takes
``http`` and ``https`` addresses only, without user or password, and reads at
most ``MAX_RESPONSE_BYTES + 1`` bytes of a reply.

``post_json`` turns every expected failure into an ``LLMError`` through
``errors.error``: a timeout is ``timeout``, status 429 is ``rate_limit`` and
everything else is ``unavailable``, unless the caller's ``classify`` names
another kind for a status. No reply text goes into an exception.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import math
import socket
import ssl
import threading
import time
from collections.abc import Callable, Mapping
from typing import cast
from urllib.parse import SplitResult, urlsplit

from ..ports import LLMErrorKind
from . import errors

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
HTTP_OK = 200
HTTP_TOO_MANY_REQUESTS = 429

BAD_URL_TEXT = "the address must be http or https with a host and without user or password"

Transport = Callable[[str, Mapping[str, str], bytes, float], tuple[int, bytes]]
"""``(url, headers, body, timeout_s) -> (status, body)``; see the module docstring."""

Failure = tuple[LLMErrorKind, str]
Classifier = Callable[[int, bytes], Failure | None]
"""``(status, body) -> (kind, code)`` for a status that is not 200, or ``None`` for the default.

The body is given so that a documented field of an error reply can choose the
kind. A classifier copies nothing from it.
"""


def checked_url(url: str) -> SplitResult:
    """``url`` split, or ``ValueError`` with a fixed text that repeats no part of it."""
    parts: SplitResult | None = None
    with contextlib.suppress(ValueError):
        candidate = urlsplit(url)
        _ = candidate.port
        parts = candidate
    if (
        parts is None
        or parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.fragment
    ):
        raise ValueError(BAD_URL_TEXT)
    return parts


def usable_timeout(value: float) -> bool:
    return math.isfinite(value) and value > 0


def default_transport(
    url: str, headers: Mapping[str, str], body: bytes, timeout_s: float
) -> tuple[int, bytes]:
    """POST ``body`` to ``url`` and return the status and at most the size limit plus one byte."""
    parts = checked_url(url)
    if not usable_timeout(timeout_s):
        raise TimeoutError
    host = parts.hostname or ""
    connection: http.client.HTTPConnection
    if parts.scheme == "https":
        connection = http.client.HTTPSConnection(
            host, parts.port, timeout=timeout_s, context=ssl.create_default_context()
        )
    else:
        connection = http.client.HTTPConnection(host, parts.port, timeout=timeout_s)
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    expired = threading.Event()
    # The socket is kept here because ``http.client`` drops its own reference
    # once a reply that closes the connection has started.
    opened: list[socket.socket] = []

    def end_call() -> None:
        expired.set()
        for open_socket in opened:
            with contextlib.suppress(OSError):
                open_socket.shutdown(socket.SHUT_RDWR)

    status = 0
    data = b""
    timed_out = False
    failed = False
    timer: threading.Timer | None = None
    started = time.monotonic()
    try:
        connection.connect()
        opened.append(connection.sock)
        timer = threading.Timer(max(timeout_s - (time.monotonic() - started), 0.0), end_call)
        timer.daemon = True
        timer.start()
        connection.request("POST", target, body=body, headers=dict(headers))
        response = connection.getresponse()
        status = response.status
        data = response.read(MAX_RESPONSE_BYTES + 1)
    except TimeoutError:
        timed_out = True
    except (OSError, http.client.HTTPException):
        failed = True
    finally:
        if timer is not None:
            timer.cancel()
        connection.close()
    if timed_out or expired.is_set():
        raise TimeoutError
    if failed:
        raise ConnectionError
    return status, data


def json_object(data: bytes) -> dict[str, object] | None:
    """``data`` as a JSON object, or ``None`` when it is anything else."""
    value: object = None
    with contextlib.suppress(ValueError, RecursionError):
        value = json.loads(data)
    return cast("dict[str, object]", value) if isinstance(value, dict) else None


def count(value: object) -> int:
    """A token count a reply reports, or 0 when the field is no such number."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def post_json(
    transport: Transport,
    url: str,
    headers: Mapping[str, str],
    payload: Mapping[str, object],
    timeout_s: float,
    *,
    classify: Classifier | None = None,
) -> dict[str, object]:
    """Send ``payload`` as JSON and return the reply's object, or raise ``LLMError``."""
    if not usable_timeout(timeout_s):
        raise errors.error(LLMErrorKind.TIMEOUT, errors.TIMED_OUT)
    body = json.dumps(payload).encode("utf-8")
    sent = {**headers, "content-type": "application/json"}
    failure: Failure = (LLMErrorKind.UNAVAILABLE, errors.UNREACHABLE)
    reply: tuple[int, bytes] | None = None
    try:
        reply = transport(url, sent, body, timeout_s)
    except TimeoutError:
        failure = (LLMErrorKind.TIMEOUT, errors.TIMED_OUT)
    except OSError:
        failure = (LLMErrorKind.UNAVAILABLE, errors.UNREACHABLE)
    if reply is None:
        raise errors.error(*failure)
    status, data = reply
    if status != HTTP_OK:
        named = classify(status, data) if classify is not None else None
        raise errors.error(*(named or _status_failure(status)))
    if len(data) > MAX_RESPONSE_BYTES:
        raise errors.error(LLMErrorKind.UNAVAILABLE, errors.REPLY_TOO_LARGE)
    decoded = json_object(data)
    if decoded is None:
        raise errors.error(LLMErrorKind.UNAVAILABLE, errors.BAD_REPLY)
    return decoded


def _status_failure(status: int) -> Failure:
    if status == HTTP_TOO_MANY_REQUESTS:
        return (LLMErrorKind.RATE_LIMIT, errors.RATE_LIMITED)
    return (LLMErrorKind.UNAVAILABLE, errors.SERVICE_ERROR)
