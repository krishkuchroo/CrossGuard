"""Tracer: a signed ``pull_request`` delivery goes through the receiver into a recording submit."""

from __future__ import annotations

import json
import secrets

from crossguard_api.app import AppDeps, create_app
from crossguard_api.events import Trigger
from crossguard_api.signature import sign
from crossguard_api.state import MemoryStateStore
from crossguard_api.testclient import SyncClient
from crossguard_pipeline import PullRequestRef, ServiceAllowlist
from crossguard_testkit.fixtures import PULL_REQUEST_OPENED


def test_signed_pull_request_is_accepted_and_submitted() -> None:
    secret = secrets.token_bytes(32)
    submitted: list[Trigger] = []

    def submit(trigger: Trigger) -> str:
        submitted.append(trigger)
        return "run-under-test"

    deps = AppDeps(
        webhook_secret=secret,
        max_payload_bytes=1_000_000,
        allowlist=ServiceAllowlist(
            installation_ids=frozenset({9001}), repository_ids=frozenset({5001})
        ),
        state=MemoryStateStore(),
        submit=submit,
    )
    client = SyncClient(create_app(deps))
    body = PULL_REQUEST_OPENED.read_bytes()
    response = client.post(
        "/webhooks/github",
        content=body,
        headers={
            "X-Hub-Signature-256": sign(secret, body),
            "X-GitHub-Delivery": "tracer-delivery-1",
            "X-GitHub-Event": "pull_request",
        },
    )
    assert response.status_code == 202
    assert response.json() == {"status": "accepted", "run_id": "run-under-test"}
    assert submitted == [PullRequestRef.from_pull_request_event(json.loads(body))]

    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404
