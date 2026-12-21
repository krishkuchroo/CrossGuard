"""The Docker argument builders, the child environment and ``DockerCliRuntime`` against a fake
``docker`` executable. No Docker daemon and no network are involved."""

from __future__ import annotations

import json
import logging
import os
import secrets
import stat
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

from crossguard_sandbox.config import RunLimits
from crossguard_sandbox.runtime import (
    DockerCliRuntime,
    build_argv,
    child_env,
    kill_argv,
    run_argv,
)

IMAGE = "sha256:" + "cd" * 32
NAME = "crossguard-run-" + "1" * 32
TAG = "crossguard-target:" + "2" * 32
STDERR_TEXT = "stderr-text-that-must-not-travel"


def test_run_argv_second_literal() -> None:
    limits = RunLimits(memory_mb=512, cpus=0.5, pids=64, work_mb=128)
    assert run_argv(
        docker="/usr/bin/docker",
        image_id=IMAGE,
        name=NAME,
        network="crossguard-internal",
        limits=limits,
    ) == [
        "/usr/bin/docker",
        "run",
        "--rm",
        "--name",
        NAME,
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
        IMAGE,
        "-I",
        "/opt/crossguard/runner.py",
    ]


def test_build_and_kill_argv_literals() -> None:
    assert build_argv(docker="docker", tag=TAG) == [
        "docker",
        "build",
        "--quiet",
        "--network",
        "default",
        "--pull=false",
        "--no-cache=false",
        "--label",
        "crossguard.run=" + "2" * 32,
        "--tag",
        TAG,
        "-",
    ]
    assert kill_argv(docker="docker", name=NAME) == ["docker", "kill", NAME]


@pytest.mark.parametrize(
    "bad",
    [
        IMAGE + " --privileged",
        "-" + IMAGE,
        IMAGE + "\n",
        "sha256:" + "CD" * 32,
        "",
    ],
)
def test_builders_refuse_a_bad_image_id(bad: str) -> None:
    with pytest.raises(ValueError):
        run_argv(docker="docker", image_id=bad, name=NAME, network="none", limits=RunLimits())


@pytest.mark.parametrize("bad", [NAME + " x", "--" + NAME, "crossguard-run-abc", NAME + "\n"])
def test_builders_refuse_a_bad_name(bad: str) -> None:
    with pytest.raises(ValueError):
        run_argv(docker="docker", image_id=IMAGE, name=bad, network="none", limits=RunLimits())
    with pytest.raises(ValueError):
        kill_argv(docker="docker", name=bad)


@pytest.mark.parametrize("bad", ["host", "bridge", "default", "a b", "-net", "container:x", ""])
def test_builders_refuse_a_bad_network(bad: str) -> None:
    with pytest.raises(ValueError):
        run_argv(docker="docker", image_id=IMAGE, name=NAME, network=bad, limits=RunLimits())


@pytest.mark.parametrize(
    "bad", [TAG + " x", "-" + TAG, "crossguard-target:abc", "other:" + "2" * 32]
)
def test_builders_refuse_a_bad_tag(bad: str) -> None:
    with pytest.raises(ValueError):
        build_argv(docker="docker", tag=bad)


def test_child_env_passes_only_the_fixed_names() -> None:
    canary = "CROSSGUARD_TEST_" + secrets.token_hex(4).upper()
    environ = {
        "PATH": "/usr/bin",
        "DOCKER_HOST": "unix:///var/run/docker.sock",
        "HOME": "/home/someone",
        canary: secrets.token_hex(8),
    }
    assert child_env(environ, build=False, home="/h") == {
        "PATH": "/usr/bin",
        "DOCKER_HOST": "unix:///var/run/docker.sock",
        "HOME": "/h",
        "DOCKER_CONFIG": "/h",
    }
    assert child_env(environ, build=True, home="/h") == {
        "PATH": "/usr/bin",
        "DOCKER_HOST": "unix:///var/run/docker.sock",
        "HOME": "/h",
        "DOCKER_CONFIG": "/h",
        "DOCKER_BUILDKIT": "1",
    }
    assert child_env({}, build=False, home="/h") == {"HOME": "/h", "DOCKER_CONFIG": "/h"}


def _fake_docker(tmp_path: Path, mode: str) -> tuple[Path, Path]:
    """An executable that logs its argv, environment names and stdin size, then acts by mode."""
    log = tmp_path / "calls.jsonl"
    script = tmp_path / "docker"
    script.write_text(
        f"""#!{sys.executable}
import json, os, sys, time
args = sys.argv[1:]
data = b"" if args[:1] == ["kill"] else sys.stdin.buffer.read()
with open({str(log)!r}, "a") as handle:
    row = {{"argv": sys.argv, "env": sorted(os.environ), "stdin": len(data)}}
    handle.write(json.dumps(row) + "\\n")
sys.stderr.write({STDERR_TEXT!r})
mode = {mode!r}
if args[:1] == ["build"]:
    if mode == "build-fail":
        sys.exit(3)
    print("sha256:" + "ef" * 32 if mode != "build-bad" else "not-an-id")
elif args[:1] == ["run"]:
    if mode == "echo":
        print("line-from-container", flush=True)
    elif mode == "sleep":
        time.sleep(30)
    elif mode == "flood":
        sys.stdout.buffer.write(b"x" * 2_000_000)
        sys.stdout.buffer.flush()
    elif mode == "exit5":
        sys.exit(5)
"""
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script, log


@dataclass(frozen=True)
class Call:
    argv: list[str]
    env: list[str]
    stdin: int


def _calls(log: Path) -> list[Call]:
    rows: list[Call] = []
    for line in log.read_text().splitlines():
        raw = json.loads(line)
        rows.append(Call(list(raw["argv"]), list(raw["env"]), int(raw["stdin"])))
    return rows


def _runtime(script: Path, limits: RunLimits, canary: str | None = None) -> DockerCliRuntime:
    environ = {"PATH": os.environ.get("PATH", ""), "DOCKER_HOST": "unix:///nowhere.sock"}
    if canary is not None:
        environ["CROSSGUARD_CANARY"] = canary
    return DockerCliRuntime(
        str(script),
        limits=limits,
        environ=environ,
        kill_grace_seconds=0.5,
        name_factory=lambda: NAME,
        home=script.parent,
    )


def test_run_child_argv_equals_run_argv_and_environment_is_filtered(tmp_path: Path) -> None:
    script, log = _fake_docker(tmp_path, "echo")
    canary = secrets.token_hex(12)
    runtime = _runtime(script, RunLimits(), canary)
    output = runtime.run(IMAGE, stdin=b"job-bytes", network="none", limits=RunLimits())
    assert output.exit_code == 0
    assert output.timed_out is False
    assert output.stdout == b"line-from-container\n"
    (call,) = _calls(log)
    assert call.argv == run_argv(
        docker=str(script), image_id=IMAGE, name=NAME, network="none", limits=RunLimits()
    )
    assert call.stdin == len(b"job-bytes")
    names = call.env
    assert "CROSSGUARD_CANARY" not in names
    for expected in ("PATH", "DOCKER_HOST", "HOME", "DOCKER_CONFIG"):
        assert expected in names
    # An interpreter may add a variable or two of its own; nothing else may appear.
    extras = set(names) - {"PATH", "DOCKER_HOST", "HOME", "DOCKER_CONFIG"}
    assert extras <= {"LC_CTYPE", "__PYVENV_LAUNCHER__", "__CF_USER_TEXT_ENCODING"}


def test_run_nonzero_exit_is_reported_without_stderr(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    script, _ = _fake_docker(tmp_path, "exit5")
    runtime = _runtime(script, RunLimits())
    with caplog.at_level(logging.DEBUG):
        output = runtime.run(IMAGE, stdin=b"{}", network="none", limits=RunLimits())
    assert output.exit_code == 5
    assert STDERR_TEXT not in caplog.text
    assert f"stderr_bytes={len(STDERR_TEXT)}" in caplog.text


def test_run_past_the_timeout_runs_kill_and_sets_the_flag(tmp_path: Path) -> None:
    script, log = _fake_docker(tmp_path, "sleep")
    limits = RunLimits().model_copy(update={"timeout_seconds": 1, "phase_timeout_seconds": 1})
    runtime = _runtime(script, limits)
    started = time.monotonic()
    output = runtime.run(IMAGE, stdin=b"{}", network="none", limits=limits)
    assert time.monotonic() - started < 10
    assert output.timed_out is True
    assert output.exit_code != 0
    calls = _calls(log)
    assert [call.argv[1] for call in calls] == ["run", "kill"]
    assert calls[1].argv == kill_argv(docker=str(script), name=NAME)


def test_run_output_past_the_cap_is_cut_and_killed(tmp_path: Path) -> None:
    script, log = _fake_docker(tmp_path, "flood")
    limits = RunLimits(max_output_bytes=10_000)
    runtime = _runtime(script, limits)
    output = runtime.run(IMAGE, stdin=b"{}", network="none", limits=limits)
    assert len(output.stdout) == 10_000
    assert output.exit_code != 0
    assert output.timed_out is False
    assert [call.argv[1] for call in _calls(log)] == ["run", "kill"]  # type: ignore[index]


def test_build_returns_the_id_and_uses_the_build_environment(tmp_path: Path) -> None:
    script, log = _fake_docker(tmp_path, "build")
    runtime = _runtime(script, RunLimits())
    assert runtime.build(b"tar-bytes", tag=TAG) == "sha256:" + "ef" * 32
    (call,) = _calls(log)
    assert call.argv == build_argv(docker=str(script), tag=TAG)
    assert call.stdin == len(b"tar-bytes")
    assert "DOCKER_BUILDKIT" in call.env


@pytest.mark.parametrize("mode", ["build-fail", "build-bad"])
def test_build_failures_name_only_the_code(
    tmp_path: Path, mode: str, caplog: pytest.LogCaptureFixture
) -> None:
    script, _ = _fake_docker(tmp_path, mode)
    runtime = _runtime(script, RunLimits())
    with caplog.at_level(logging.DEBUG), pytest.raises(RuntimeError) as raised:
        runtime.build(b"tar", tag=TAG)
    assert STDERR_TEXT not in str(raised.value)
    assert STDERR_TEXT not in caplog.text


def test_a_missing_docker_binary_is_a_runtime_error(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path / "absent", RunLimits())
    with pytest.raises(RuntimeError):
        runtime.build(b"tar", tag=TAG)
    with pytest.raises(RuntimeError):
        runtime.run(IMAGE, stdin=b"{}", network="none", limits=RunLimits())
