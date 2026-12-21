"""The receiver's refusal cases and routing, driven through the ASGI app."""

from __future__ import annotations

import json
import logging
import secrets
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass, field

import httpx
import pytest

from crossguard_api.app import AppDeps, create_app
from crossguard_api.events import Trigger
from crossguard_api.signature import sign
from crossguard_api.state import MemoryStateStore
from crossguard_api.testclient import SyncClient
from crossguard_pipeline import EntryPoint, PullRequestLocator, PullRequestRef, ServiceAllowlist
from crossguard_testkit.fixtures import PULL_REQUEST_OPENED, load_webhook

CAP = 4096


class CountingState(MemoryStateStore):
    """A state store that counts delivery records, to show refused requests touch nothing."""

    def __init__(self) -> None:
        super().__init__()
        self.calls = 0

    def record_delivery(self, delivery_id: str) -> bool:
        self.calls += 1
        return super().record_delivery(delivery_id)


@dataclass
class Rig:
    secret: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    state: CountingState = field(default_factory=CountingState)
    submitted: list[Trigger] = field(default_factory=list[Trigger])
    installations: frozenset[int] = frozenset({9001})
    repositories: frozenset[int] = frozenset({5001})

    def submit(self, trigger: Trigger) -> str:
        self.submitted.append(trigger)
        return f"run-{len(self.submitted)}"

    def client(self) -> SyncClient:
        deps = AppDeps(
            webhook_secret=self.secret,
            max_payload_bytes=CAP,
            allowlist=ServiceAllowlist(
                installation_ids=self.installations, repository_ids=self.repositories
            ),
            state=self.state,
            submit=self.submit,
        )
        return SyncClient(create_app(deps))

    def headers(
        self, body: bytes, *, event: str | None = "pull_request", delivery: str | None = "d-1"
    ) -> dict[str, str]:
        headers = {"X-Hub-Signature-256": sign(self.secret, body)}
        if event is not None:
            headers["X-GitHub-Event"] = event
        if delivery is not None:
            headers["X-GitHub-Delivery"] = delivery
        return headers


def _post(rig: Rig, body: bytes, headers: Mapping[str, str]) -> httpx.Response:
    return rig.client().post("/webhooks/github", content=body, headers=headers)


def _fixture_body() -> bytes:
    return PULL_REQUEST_OPENED.read_bytes()


def test_declared_oversized_body_is_413_before_any_state() -> None:
    rig = Rig()
    body = b"x" * (CAP + 1)
    response = _post(rig, body, rig.headers(body))
    assert response.status_code == 413
    assert rig.state.calls == 0
    assert rig.submitted == []


def test_streamed_oversized_body_is_413_before_any_state() -> None:
    rig = Rig()

    async def chunks() -> AsyncIterator[bytes]:
        for _ in range(CAP // 512 + 2):
            yield b"y" * 512

    response = rig.client().post(
        "/webhooks/github", content=chunks(), headers=rig.headers(b"unrelated")
    )
    assert response.status_code == 413
    assert rig.state.calls == 0
    assert rig.submitted == []


def test_a_non_integer_content_length_is_400() -> None:
    rig = Rig()
    body = _fixture_body()
    headers = {**rig.headers(body), "Content-Length": "many"}
    response = rig.client().post("/webhooks/github", content=body, headers=headers)
    assert response.status_code == 400


@pytest.mark.parametrize("kind", ["missing", "malformed", "wrong-prefix", "wrong-secret"])
def test_bad_signatures_are_401_and_touch_nothing(
    kind: str, caplog: pytest.LogCaptureFixture
) -> None:
    rig = Rig()
    body = _fixture_body()
    headers = rig.headers(body)
    if kind == "missing":
        del headers["X-Hub-Signature-256"]
    elif kind == "malformed":
        headers["X-Hub-Signature-256"] = "sha256=not-hex"
    elif kind == "wrong-prefix":
        headers["X-Hub-Signature-256"] = headers["X-Hub-Signature-256"].replace("sha256=", "sha1=")
    else:
        headers["X-Hub-Signature-256"] = sign(secrets.token_bytes(32), body)
    with caplog.at_level(logging.DEBUG):
        response = _post(rig, body, headers)
    assert response.status_code == 401
    assert rig.state.calls == 0
    assert rig.submitted == []
    assert "d-1" not in caplog.text


@pytest.mark.parametrize("missing", ["event", "delivery"])
def test_missing_headers_are_400(missing: str) -> None:
    rig = Rig()
    body = _fixture_body()
    headers = rig.headers(
        body,
        event=None if missing == "event" else "pull_request",
        delivery=None if missing == "delivery" else "d-1",
    )
    assert _post(rig, body, headers).status_code == 400
    assert rig.state.calls == 0


def test_a_json_array_and_invalid_json_are_400() -> None:
    rig = Rig()
    for body in (b"[1, 2]", b"{not json", b"\xff\xfe"):
        assert _post(rig, body, rig.headers(body)).status_code == 400
    assert rig.state.calls == 0
    assert rig.submitted == []


def test_signed_delivery_is_accepted_once_and_a_repeat_is_a_duplicate() -> None:
    rig = Rig()
    body = _fixture_body()
    first = _post(rig, body, rig.headers(body))
    again = _post(rig, body, rig.headers(body))
    assert first.status_code == 202
    assert first.json() == {"status": "accepted", "run_id": "run-1"}
    assert again.status_code == 200
    assert again.json() == {"status": "duplicate"}
    assert len(rig.submitted) == 1
    assert rig.submitted[0] == PullRequestRef.from_pull_request_event(json.loads(body))


@pytest.mark.parametrize("which", ["installation", "repository"])
def test_not_allowlisted_deliveries_are_ignored(which: str) -> None:
    rig = Rig()
    if which == "installation":
        rig.installations = frozenset({1})
    else:
        rig.repositories = frozenset({1})
    body = _fixture_body()
    response = _post(rig, body, rig.headers(body))
    assert response.status_code == 200
    assert response.json() == {"status": "ignored", "reason": "not_allowlisted"}
    assert rig.submitted == []


def test_absent_ids_are_not_allowlisted() -> None:
    rig = Rig()
    payload = load_webhook()
    del payload["installation"]
    body = json.dumps(payload).encode()
    response = _post(rig, body, rig.headers(body))
    assert response.json() == {"status": "ignored", "reason": "not_allowlisted"}
    assert rig.submitted == []


def test_the_author_is_not_checked_at_the_door() -> None:
    rig = Rig()  # no user ids are allowlisted at all
    body = _fixture_body()
    assert _post(rig, body, rig.headers(body)).status_code == 202


def test_ignored_events_answer_200_with_a_reason() -> None:
    rig = Rig()
    payload = load_webhook()
    payload["action"] = "closed"
    body = json.dumps(payload).encode()
    response = _post(rig, body, rig.headers(body))
    assert response.status_code == 200
    assert response.json() == {"status": "ignored", "reason": "unsupported_action"}


def test_a_comment_command_is_submitted_as_a_locator() -> None:
    rig = Rig()
    payload: dict[str, object] = {
        "action": "created",
        "issue": {"number": 7, "pull_request": {}},
        "comment": {"id": 12, "body": "/crossguard approve F-1 fine", "user": {"id": 1001}},
        "repository": {"id": 5001, "full_name": "example-org/acme-ledger"},
        "installation": {"id": 9001},
    }
    body = json.dumps(payload).encode()
    response = _post(rig, body, rig.headers(body, event="issue_comment"))
    assert response.status_code == 202
    assert isinstance(rig.submitted[0], PullRequestLocator)
    assert rig.submitted[0].entry is EntryPoint.ISSUE_COMMENT_COMMAND


def test_a_failing_submit_is_503_and_logs_only_the_type(caplog: pytest.LogCaptureFixture) -> None:
    rig = Rig()
    marker = "marker-failure-0045"

    def failing(trigger: Trigger) -> str:
        raise RuntimeError(marker)

    deps = AppDeps(
        webhook_secret=rig.secret,
        max_payload_bytes=CAP,
        allowlist=ServiceAllowlist(
            installation_ids=frozenset({9001}), repository_ids=frozenset({5001})
        ),
        state=rig.state,
        submit=failing,
    )
    body = _fixture_body()
    with caplog.at_level(logging.DEBUG):
        response = SyncClient(create_app(deps)).post(
            "/webhooks/github", content=body, headers=rig.headers(body)
        )
    assert response.status_code == 503
    assert response.json() == {"status": "error", "reason": "submit_failed"}
    assert marker not in caplog.text
    assert "RuntimeError" in caplog.text


def test_a_marker_in_a_comment_body_never_reaches_the_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    rig = Rig()
    marker = "marker-comment-0046"
    bodies = [f"/crossguard approve F-1 {marker}", f"just chatting {marker}"]
    with caplog.at_level(logging.DEBUG):
        for number, text in enumerate(bodies):
            payload: dict[str, object] = {
                "action": "created",
                "issue": {"number": 7, "pull_request": {}},
                "comment": {"id": 12 + number, "body": text, "user": {"id": 1001}},
                "repository": {"id": 5001, "full_name": "example-org/acme-ledger"},
                "installation": {"id": 9001},
            }
            body = json.dumps(payload).encode()
            headers = rig.headers(body, event="issue_comment", delivery=f"c-{number}")
            assert _post(rig, body, headers).status_code in (200, 202)
    assert caplog.text
    assert marker not in caplog.text


def test_unknown_paths_and_methods_are_refused() -> None:
    rig = Rig()
    client = rig.client()
    assert client.get("/webhooks/github").status_code == 405
    assert client.post("/healthz").status_code == 405
