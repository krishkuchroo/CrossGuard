"""The launcher app: the tracer from a run request to the fixed Docker argument list."""

from __future__ import annotations

import json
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
