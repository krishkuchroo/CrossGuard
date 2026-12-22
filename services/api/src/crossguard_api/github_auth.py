"""GitHub App authentication: a short-lived App JWT, exchanged for installation tokens.

The private key and the tokens are held in private attributes and never reach a log line, a
``repr`` or an exception message.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from datetime import datetime
from typing import cast

import httpx
import jwt

from .github_port import GitHubError, RequestObserver, ignore_request, observed

_JWT_BACKDATE_SECONDS = 60
_JWT_LIFETIME_SECONDS = 540
_EXPIRY_MARGIN_SECONDS = 60
_REPLY_MAX_BYTES = 64 * 1024
_TOKEN_TEMPLATE = "/app/installations/{id}/access_tokens"


class AppAuth:
    def __init__(
        self,
        app_id: int,
        private_key_pem: str | bytes,
        http: httpx.Client,
        *,
        clock: Callable[[], float] = time.time,
        observe: RequestObserver = ignore_request,
    ) -> None:
        self._app_id = app_id
        self._key = private_key_pem
        self._http = http
        self._clock = clock
        self._observe = observe
        self._lock = threading.Lock()
        self._tokens: dict[int, tuple[str, float]] = {}

    def __repr__(self) -> str:
        return f"AppAuth(app_id={self._app_id})"

    def app_jwt(self) -> str:
        """A fresh App JWT: ``iat`` 60 s in the past, ``exp`` 9 minutes ahead."""
        now = int(self._clock())
        claims = {
            "iat": now - _JWT_BACKDATE_SECONDS,
            "exp": now + _JWT_LIFETIME_SECONDS,
            "iss": str(self._app_id),
        }
        try:
            return jwt.encode(claims, self._key, algorithm="RS256")
        except Exception:
            # the library's message can describe the key; the cause is dropped on purpose
            raise GitHubError("cannot sign the App JWT: check the private key file") from None

    def installation_token(self, installation_id: int) -> str:
        """The cached installation token, exchanged anew once within 60 s of its expiry."""
        if installation_id < 1:
            raise GitHubError("installation id must be positive")
        with self._lock:
            cached = self._tokens.get(installation_id)
            if cached is not None and cached[1] - _EXPIRY_MARGIN_SECONDS > self._clock():
                return cached[0]
            token, expires_at = self._exchange(installation_id)
            self._tokens[installation_id] = (token, expires_at)
            return token

    def _exchange(self, installation_id: int) -> tuple[str, float]:
        path = f"/app/installations/{installation_id}/access_tokens"
        headers = {"Authorization": f"Bearer {self.app_jwt()}"}
        try:
            with observed(self._observe, "POST", _TOKEN_TEMPLATE) as sent:
                response = self._http.post(path, headers=headers)
                sent.status = response.status_code
            body = response.content
        except (httpx.HTTPError, httpx.InvalidURL):
            raise GitHubError(f"POST {_TOKEN_TEMPLATE}: transport error") from None
        if response.status_code != 201 and response.status_code != 200:
            raise GitHubError(f"POST {_TOKEN_TEMPLATE}: status {response.status_code}")
        if len(body) > _REPLY_MAX_BYTES:
            raise GitHubError(f"POST {_TOKEN_TEMPLATE}: reply too large")
        try:
            parsed = cast("object", json.loads(body))
            if not isinstance(parsed, dict):
                raise TypeError
            data = cast("dict[str, object]", parsed)
            token = data["token"]
            expires_text = data["expires_at"]
            if not isinstance(token, str) or not token or not isinstance(expires_text, str):
                raise TypeError
            expires_at = datetime.fromisoformat(expires_text).timestamp()
        except (ValueError, TypeError, KeyError):
            raise GitHubError(f"POST {_TOKEN_TEMPLATE}: malformed reply") from None
        return token, expires_at
