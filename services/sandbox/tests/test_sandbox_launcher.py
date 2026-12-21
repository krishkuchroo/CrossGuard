"""The launcher app: the tracer from a run request to the fixed Docker argument list."""

from __future__ import annotations

import json
import logging
import re
import secrets

import pytest

from crossguard_sandbox.config import RunLimits
from crossguard_sandbox.launcher import LauncherDeps, Slots, create_launcher_app
from crossguard_sandbox.runtime import TAG
from crossguard_sandbox.testclient import SyncClient
from crossguard_sandbox.testing import (
    FAKE_IMAGE_ID,
    FAKE_NAME,
    RecordingRuntime,
    make_tar,
    valid_members,
)

TAR = {"content-type": "application/x-tar"}


@pytest.fixture
def token() -> str:
    return secrets.token_hex(24)


def auth(token: str) -> dict[str, str]:
    return {"authorization": f"Bearer {token}"}


def make(
    token: str,
    runtime: RecordingRuntime,
    *,
    limits: RunLimits | None = None,
    internal_network: str | None = None,
    max_context_bytes: int = 209_715_200,
    slots: Slots | None = None,
) -> SyncClient:
    deps = LauncherDeps(
        token=token.encode(),
        runtime=runtime,
        limits=limits if limits is not None else RunLimits(),
        internal_network=internal_network,
        max_context_bytes=max_context_bytes,
        slots=slots if slots is not None else Slots(1),
    )
    return SyncClient(create_launcher_app(deps))


def build(client: SyncClient, token: str) -> str:
    response = client.post(
        "/v1/build", content=make_tar(valid_members()), headers={**auth(token), **TAR}
    )
    assert response.status_code == 200
    image_id = response.json()["image_id"]
    assert isinstance(image_id, str)
    return image_id


def test_tracer_run_reaches_the_runtime_with_the_fixed_argv(token: str) -> None:
    runtime = RecordingRuntime()
    client = make(token, runtime)
    image_id = build(client, token)
    assert image_id == FAKE_IMAGE_ID
    assert len(runtime.builds) == 1
    assert re.fullmatch(TAG.pattern, runtime.builds[0][1])

    job = {"patch": "diff", "test_paths": ["tests"]}
    response = client.post(
        "/v1/run",
        content=json.dumps({"image_id": image_id, "job": job}).encode(),
        headers=auth(token),
    )
    assert response.status_code == 200
    assert response.json()["exit_code"] == 0
    assert len(runtime.runs) == 1
    call = runtime.runs[0]
    expected_job = {**job, "phase_timeout_seconds": 150}
    assert call.stdin == json.dumps(expected_job, separators=(",", ":")).encode()
    assert call.argv == [
        "docker",
        "run",
        "--rm",
        "--name",
        FAKE_NAME,
        "--network",
        "none",
        "--read-only",
        "--user",
        "65534:65534",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "256",
        "--memory",
        "1024m",
        "--memory-swap",
        "1024m",
        "--cpus",
        "1.0",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=64m",
        "--tmpfs",
        "/work:rw,exec,nosuid,nodev,size=512m,uid=65534,gid=65534",
        "--workdir",
        "/work",
        "--interactive",
        "--entrypoint",
        "python",
        FAKE_IMAGE_ID,
        "-I",
        "/opt/crossguard/runner.py",
    ]


FORBIDDEN_FLAGS = (
    "-v",
    "--volume",
    "--mount",
    "--privileged",
    "-e",
    "--env",
    "-p",
    "--publish",
    "--cap-add",
    "--device",
    "--pid",
    "--ipc",
    "--userns",
    "--network=host",
)


def forbidden_in(argv: list[str]) -> list[str]:
    return [item for item in argv if item in FORBIDDEN_FLAGS]


def run_body(image_id: str, /, **extra: object) -> bytes:
    body: dict[str, object] = {"image_id": image_id, "job": {"patch": "diff"}}
    body.update(extra)
    return json.dumps(body).encode()


def test_second_request_gives_its_own_full_argv(token: str) -> None:
    runtime = RecordingRuntime()
    limits = RunLimits(memory_mb=512, cpus=0.5, pids=64, work_mb=128)
    client = make(token, runtime, limits=limits, internal_network="crossguard-internal")
    image_id = build(client, token)
    response = client.post(
        "/v1/run",
        content=run_body(image_id, network="internal", timeout_seconds=40),
        headers=auth(token),
    )
    assert response.status_code == 200
    argv = runtime.runs[0].argv
    assert argv == [
        "docker",
        "run",
        "--rm",
        "--name",
        FAKE_NAME,
        "--network",
        "crossguard-internal",
        "--read-only",
        "--user",
        "65534:65534",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "64",
        "--memory",
        "512m",
        "--memory-swap",
        "512m",
        "--cpus",
        "0.5",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=64m",
        "--tmpfs",
        "/work:rw,exec,nosuid,nodev,size=128m,uid=65534,gid=65534",
        "--workdir",
        "/work",
        "--interactive",
        "--entrypoint",
        "python",
        FAKE_IMAGE_ID,
        "-I",
        "/opt/crossguard/runner.py",
    ]
    assert forbidden_in(argv) == []
    assert runtime.runs[0].limits.timeout_seconds == 40
    assert json.loads(runtime.runs[0].stdin)["phase_timeout_seconds"] == 10


def test_forbidden_flag_checker_has_a_positive_control(token: str) -> None:
    runtime = RecordingRuntime()
    client = make(token, runtime)
    image_id = build(client, token)
    client.post("/v1/run", content=run_body(image_id), headers=auth(token))
    assert forbidden_in(runtime.runs[0].argv) == []
    assert forbidden_in([*runtime.runs[0].argv, "--privileged"]) == ["--privileged"]
    assert forbidden_in(["docker", "run", "-v", "/:/host", "--network=host"]) == [
        "-v",
        "--network=host",
    ]


HOSTILE_FIELDS: list[dict[str, object]] = [
    {"volumes": ["/:/host"]},
    {"privileged": True},
    {"env": {"A": "b"}},
    {"entrypoint": "sh"},
    {"command": ["sh"]},
    {"network": "host"},
    {"network": "bridge"},
    {"image": "ubuntu"},
    {"phase_timeout_seconds": 9999},
    {"timeout_seconds": True},
    {"timeout_seconds": 0},
    {"timeout_seconds": "5"},
    {"image_id": "sha256:" + "ab" * 32 + " --privileged"},
    {"image_id": "-" + FAKE_IMAGE_ID},
    {"job": ["not", "an", "object"]},
]


@pytest.mark.parametrize("extra", HOSTILE_FIELDS)
def test_hostile_run_bodies_are_400_with_zero_runtime_calls(
    token: str, extra: dict[str, object]
) -> None:
    runtime = RecordingRuntime()
    client = make(token, runtime)
    image_id = build(client, token)
    calls_before = runtime.calls
    response = client.post("/v1/run", content=run_body(image_id, **extra), headers=auth(token))
    assert response.status_code == 400
    assert response.json() == {"status": "error", "reason": "bad_request"}
    assert runtime.calls == calls_before
    assert runtime.runs == []


@pytest.mark.parametrize("content", [b"", b"not json", b"[]", b'{"image_id": 1}'])
def test_malformed_run_bodies_are_400(token: str, content: bytes) -> None:
    runtime = RecordingRuntime()
    client = make(token, runtime)
    response = client.post("/v1/run", content=content, headers=auth(token))
    assert response.status_code == 400
    assert runtime.calls == 0


def test_unbuilt_image_id_is_400_and_does_not_run(token: str) -> None:
    runtime = RecordingRuntime()
    client = make(token, runtime)
    response = client.post("/v1/run", content=run_body("sha256:" + "11" * 32), headers=auth(token))
    assert response.status_code == 400
    assert response.json()["reason"] == "unknown_image"
    assert runtime.calls == 0


def test_internal_network_without_configuration_is_refused(token: str) -> None:
    runtime = RecordingRuntime()
    client = make(token, runtime)
    image_id = build(client, token)
    response = client.post(
        "/v1/run", content=run_body(image_id, network="internal"), headers=auth(token)
    )
    assert response.status_code == 400
    assert response.json()["reason"] == "no_internal_network"
    assert runtime.runs == []


@pytest.mark.parametrize(
    "headers",
    [{}, {"authorization": "Bearer wrong"}, {"authorization": "Basic abc"}, {"authorization": ""}],
)
def test_wrong_or_missing_token_is_401_before_anything_runs(
    token: str, headers: dict[str, str]
) -> None:
    runtime = RecordingRuntime()
    client = make(token, runtime)
    image_id = FAKE_IMAGE_ID
    for path, content in (
        ("/v1/build", make_tar(valid_members())),
        ("/v1/run", run_body(image_id)),
    ):
        response = client.post(path, content=content, headers={**headers, **TAR})
        assert response.status_code == 401
        assert response.json() == {"status": "error", "reason": "unauthorized"}
    assert runtime.calls == 0


def test_a_token_is_needed_even_for_an_oversized_body(token: str) -> None:
    runtime = RecordingRuntime()
    client = make(token, runtime, max_context_bytes=10)
    response = client.post("/v1/build", content=b"x" * 1000, headers=TAR)
    assert response.status_code == 401


def test_healthz_needs_no_token_and_says_only_ok(token: str) -> None:
    client = make(token, RecordingRuntime())
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json", "/v1/other"])
def test_no_docs_routes(token: str, path: str) -> None:
    client = make(token, RecordingRuntime())
    assert client.get(path, headers=auth(token)).status_code == 404


def test_oversized_context_is_413(token: str) -> None:
    runtime = RecordingRuntime()
    client = make(token, runtime, max_context_bytes=1024)
    response = client.post(
        "/v1/build",
        content=make_tar(valid_members()) + b"\0" * 4096,
        headers={**auth(token), **TAR},
    )
    assert response.status_code == 413
    assert runtime.calls == 0


def test_oversized_run_body_and_job_are_413(token: str) -> None:
    runtime = RecordingRuntime()
    client = make(token, runtime)
    image_id = build(client, token)
    huge = json.dumps({"image_id": image_id, "job": {"x": "a" * (5 * 1024 * 1024)}}).encode()
    assert client.post("/v1/run", content=huge, headers=auth(token)).status_code == 413
    # Under the body cap, but each character is six bytes once escaped for the container.
    wide = json.dumps(
        {"image_id": image_id, "job": {"x": "\u00e9" * 800_000}}, ensure_ascii=False
    ).encode()
    assert len(wide) < 4 * 1024 * 1024
    response = client.post("/v1/run", content=wide, headers=auth(token))
    assert response.status_code == 413
    assert runtime.runs == []


def test_requested_timeout_is_clamped_down_only(token: str) -> None:
    runtime = RecordingRuntime()
    client = make(token, runtime)
    image_id = build(client, token)
    for requested in (10_000, 5, None):
        extra: dict[str, object] = {} if requested is None else {"timeout_seconds": requested}
        response = client.post("/v1/run", content=run_body(image_id, **extra), headers=auth(token))
        assert response.status_code == 200
    configured = RunLimits().timeout_seconds
    assert [call.limits.timeout_seconds for call in runtime.runs] == [configured, 5, configured]
    assert [json.loads(call.stdin)["phase_timeout_seconds"] for call in runtime.runs] == [
        150,
        1,
        150,
    ]


def test_the_job_cannot_set_the_runner_phase_limit(token: str) -> None:
    runtime = RecordingRuntime()
    client = make(token, runtime)
    image_id = build(client, token)
    body = json.dumps(
        {"image_id": image_id, "job": {"patch": "x", "phase_timeout_seconds": 99999}}
    ).encode()
    assert client.post("/v1/run", content=body, headers=auth(token)).status_code == 200
    assert json.loads(runtime.runs[0].stdin)["phase_timeout_seconds"] == 150


def test_a_held_slot_gives_429_then_success_after_release(token: str) -> None:
    runtime = RecordingRuntime()
    slots = Slots(1)
    client = make(token, runtime, slots=slots)
    image_id = build(client, token)
    assert slots.try_acquire()
    busy = client.post("/v1/run", content=run_body(image_id), headers=auth(token))
    assert busy.status_code == 429
    assert busy.json()["reason"] == "busy"
    assert runtime.runs == []
    busy_build = client.post(
        "/v1/build", content=make_tar(valid_members()), headers={**auth(token), **TAR}
    )
    assert busy_build.status_code == 429
    slots.release()
    assert (
        client.post("/v1/run", content=run_body(image_id), headers=auth(token)).status_code == 200
    )
    assert slots.try_acquire()  # the request released its own slot


def test_build_needs_a_tar_content_type(token: str) -> None:
    runtime = RecordingRuntime()
    client = make(token, runtime)
    response = client.post(
        "/v1/build",
        content=make_tar(valid_members()),
        headers={**auth(token), "content-type": "application/json"},
    )
    assert response.status_code == 415
    assert runtime.calls == 0


def test_runtime_failures_are_502_and_leak_nothing(
    token: str, caplog: pytest.LogCaptureFixture
) -> None:
    canary = secrets.token_hex(12)
    runtime = RecordingRuntime()
    client = make(token, runtime)
    image_id = build(client, token)
    runtime.fail_run = True
    body = json.dumps({"image_id": image_id, "job": {"patch": canary}}).encode()
    with caplog.at_level(logging.DEBUG):
        run = client.post("/v1/run", content=body, headers=auth(token))
        runtime.fail_build = True
        built = client.post(
            "/v1/build", content=make_tar(valid_members()), headers={**auth(token), **TAR}
        )
    assert run.status_code == 502
    assert run.json() == {"status": "error", "reason": "run_failed"}
    assert built.status_code == 502
    assert built.json() == {"status": "error", "reason": "build_failed"}
    assert canary not in caplog.text
    assert canary not in run.text
    assert token not in caplog.text


def test_a_runtime_that_returns_a_bad_image_id_is_a_failed_build(token: str) -> None:
    runtime = RecordingRuntime(image_id="not-an-id")
    client = make(token, runtime)
    response = client.post(
        "/v1/build", content=make_tar(valid_members()), headers={**auth(token), **TAR}
    )
    assert response.status_code == 502
    assert (
        client.post("/v1/run", content=run_body("not-an-id"), headers=auth(token)).status_code
        == 400
    )
