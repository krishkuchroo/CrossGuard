"""A small synchronous test client over ``httpx`` and the ASGI app, for tests only.

``starlette.testclient`` is typed against ``httpx2``, which this workspace does not depend on,
so tests drive the app through ``httpx.ASGITransport`` instead. Lifespans are not run.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Mapping

import httpx
from fastapi import FastAPI


class SyncClient:
    def __init__(self, app: FastAPI) -> None:
        self._app = app

    async def _send(
        self,
        method: str,
        path: str,
        content: bytes | AsyncIterator[bytes] | None,
        headers: Mapping[str, str] | None,
    ) -> httpx.Response:
        transport = httpx.ASGITransport(app=self._app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.request(method, path, content=content, headers=headers)

    def get(self, path: str, *, headers: Mapping[str, str] | None = None) -> httpx.Response:
        return asyncio.run(self._send("GET", path, None, headers))

    def post(
        self,
        path: str,
        *,
        content: bytes | AsyncIterator[bytes] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> httpx.Response:
        return asyncio.run(self._send("POST", path, content, headers))
