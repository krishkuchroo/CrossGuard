"""The proxy daemon, its session service, its registration and its place in the digest."""

from __future__ import annotations

import io
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import Manifest, McpServer
from crossguard_harness.base import HarnessError
from crossguard_harness.gitsource import find_git_place, resolve_git_dirs
from crossguard_harness.install import SessionDir, create_session_dir
from crossguard_harness.profile import ProfileInputs, SandboxProfile, build_profile
from crossguard_harness.proxy import PROXY_STATUS_NAME
from crossguard_harness.proxy_config import ProxyConfig, read_proxy_config, write_proxy_config
from crossguard_harness.proxy_session import (
    PROXY_MODULE,
    RELAY_MODULE,
    ProxyService,
    ProxyServiceSpec,
    prepare_proxy_session,
    print_status_report,
    proxy_environment,
    proxy_registration,
    proxy_registration_shape,
)
from crossguard_harness.settings import compute_digests, write_session_files
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST

from .conftest import ROOT

TEST_TOKEN = "ghp_" + "t" * 36
GIT_TOOLS = ["get_decision", "git_fetch", "git_push", "open_pull_request", "view_issue"]


def _config(session_dir: str, workspace: str, **updates: Any) -> ProxyConfig:
    git_path = shutil.which("git")
    assert git_path is not None
    values: dict[str, Any] = {
        "config_version": 1,
        "session_dir": session_dir,
        "workspace_root": workspace,
        "user_home": "/nonexistent/home",
        "harness_home": "/nonexistent/harness",
        "git_dir": workspace + "/.git",
        "git_common_dir": workspace + "/.git",
        "root_session": ROOT,
        "profile": "default",
        "manifest_digest": "1" * 64,
        "pdp_socket_path": os.path.join(session_dir, "pdp.sock"),
        "git_path": git_path,
    }
    values.update(updates)
    return ProxyConfig.model_validate(values)


def _spec(session_dir: str, python: str = sys.executable, **updates: Any) -> ProxyServiceSpec:
    values: dict[str, Any] = {
        "python": python,
        "session_dir": session_dir,
        "socket_path": os.path.join(session_dir, "proxy.sock"),
        "upstream_servers": 0,
        "environ": {"PATH": os.environ["PATH"]},
    }
    values.update(updates)
    return ProxyServiceSpec(**values)


def _connects(path: str) -> bool:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(1.0)
        try:
            probe.connect(path)
        except OSError:
            return False
    return True


def _exchange(path: str, *messages: dict[str, object]) -> list[dict[str, Any]]:
    answers: list[dict[str, Any]] = []
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5.0)
        sock.connect(path)
        reader = sock.makefile("rb")
        for message in messages:
            sock.sendall(json.dumps(message).encode("utf-8") + b"\n")
            if "id" in message:
                answers.append(json.loads(reader.readline()))
    return answers


def _stub(directory: Path, name: str, body: str) -> str:
    path = directory / name
    path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    path.chmod(0o755)
    return str(path)


class _Recorder:
    """A ``popen`` that starts the real process and keeps the handle and the call."""

    def __init__(self) -> None:
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.children: list[subprocess.Popen[Any]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.Popen[Any]:
        self.calls.append((argv, kwargs))
        child = subprocess.Popen(argv, **kwargs)
        self.children.append(child)
        return child


@pytest.fixture
def workspace(real_tmp: Path) -> str:
    path = real_tmp / "ws"
    path.mkdir()
    return str(path)


def test_the_daemon_lists_the_git_tools_writes_its_status_and_leaves_on_sigterm(
    proxy_dir: str, workspace: str
) -> None:
    write_proxy_config(_config(proxy_dir, workspace))
    child = subprocess.Popen(
        [sys.executable, "-I", "-m", PROXY_MODULE, "--session-dir", proxy_dir],
        env={"PATH": os.defpath},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    path = os.path.join(proxy_dir, "proxy.sock")
    try:
        deadline = time.monotonic() + 10
        while not _connects(path):
            assert child.poll() is None, "the proxy exited before it listened"
            assert time.monotonic() < deadline, "the proxy did not listen"
            time.sleep(0.05)
        initialize, listing = _exchange(
            path,
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        assert initialize["result"]["capabilities"] == {"tools": {}}
        assert sorted(tool["name"] for tool in listing["result"]["tools"]) == GIT_TOOLS
        status_path = os.path.join(proxy_dir, PROXY_STATUS_NAME)
        assert stat.S_IMODE(os.stat(status_path).st_mode) == 0o600
        with open(status_path, encoding="utf-8") as handle:
            status = json.load(handle)
        assert sorted(status["git_tools"]) == GIT_TOOLS
        assert status["upstream_tools"] == []
        child.send_signal(signal.SIGTERM)
        assert child.wait(timeout=10) == 0
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        if child.stderr is not None:
            child.stderr.close()
    assert not os.path.exists(path)


def test_a_daemon_without_its_configuration_exits_2(proxy_dir: str) -> None:
    done = subprocess.run(
        [sys.executable, "-I", "-m", PROXY_MODULE, "--session-dir", proxy_dir],
        env={"PATH": os.defpath},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert done.returncode == 2
    assert done.stderr.startswith("crossguard proxy: ")


def test_the_real_proxy_listens_after_start_and_is_gone_after_stop(
    proxy_dir: str, workspace: str
) -> None:
    write_proxy_config(_config(proxy_dir, workspace))
    service = ProxyService.from_spec(_spec(proxy_dir))
    service.start()
    path = os.path.join(proxy_dir, "proxy.sock")
    try:
        assert _connects(path)
    finally:
        service.stop()
    assert not os.path.exists(path)
    service.stop()
    assert stat.S_IMODE(os.stat(os.path.join(proxy_dir, "proxy.log")).st_mode) == 0o600


def test_a_proxy_that_exits_before_listening_names_the_log(proxy_dir: str, real_tmp: Path) -> None:
    service = ProxyService(_spec(proxy_dir, _stub(real_tmp, "exit3", "exit 3")))
    with pytest.raises(HarnessError) as raised:
        service.start()
    assert "MCP proxy" in raised.value.message
    assert "proxy.log" in raised.value.message
    assert "status 3" in raised.value.message


def test_a_proxy_that_never_listens_is_terminated_after_the_timeout(
    proxy_dir: str, real_tmp: Path
) -> None:
    recorder = _Recorder()
    service = ProxyService(
        _spec(proxy_dir, _stub(real_tmp, "sleeper", "exec sleep 30")),
        start_timeout=0.5,
        popen=recorder,
    )
    with pytest.raises(HarnessError, match="did not listen"):
        service.start()
    assert recorder.children[0].poll() is not None


def test_the_child_gets_the_credentials_and_only_the_listed_names(
    proxy_dir: str, real_tmp: Path
) -> None:
    environ = {
        "PATH": "/usr/bin",
        "HOME": "/home/someone",
        "GH_TOKEN": TEST_TOKEN,
        "SSH_AUTH_SOCK": "/tmp/agent.sock",
        "CROSSGUARD_ROOT_SESSION": ROOT,
        "GIT_CONFIG_COUNT": "1",
        "UNRELATED_NAME": "x",
    }
    recorder = _Recorder()
    spec = _spec(proxy_dir, _stub(real_tmp, "exit1", "exit 1"), environ=environ)
    with pytest.raises(HarnessError):
        ProxyService(spec, popen=recorder).start()
    (argv, kwargs), *_ = recorder.calls
    assert argv == [spec.python, "-I", "-m", PROXY_MODULE, "--session-dir", proxy_dir]
    assert kwargs["cwd"] == proxy_dir
    assert kwargs["start_new_session"] is True
    assert kwargs["stdin"] == subprocess.DEVNULL
    assert kwargs["env"] == proxy_environment(environ)
    assert kwargs["env"] == {
        "PATH": "/usr/bin",
        "HOME": "/home/someone",
        "GH_TOKEN": TEST_TOKEN,
        "SSH_AUTH_SOCK": "/tmp/agent.sock",
    }
    assert TEST_TOKEN not in repr(spec)


def _write_status(session_dir: str, **fields: object) -> None:
    status: dict[str, object] = {
        "git_tools": GIT_TOOLS,
        "upstream_tools": [],
        "unavailable": [],
        "refused": [],
        "unlisted_tools": {},
    }
    status.update(fields)
    Path(session_dir, PROXY_STATUS_NAME).write_text(json.dumps(status), encoding="utf-8")


def test_the_report_names_an_unavailable_server_and_a_refused_tool(proxy_dir: str) -> None:
    _write_status(
        proxy_dir,
        unavailable=[{"server": "issues", "reason": "the egress proxy is not built"}],
        refused=[{"server": "docs", "tool": "search", "reason": "descriptor hash mismatch"}],
    )
    stream = io.StringIO()
    print_status_report(proxy_dir, stream)
    assert stream.getvalue().splitlines() == [
        "crossguard harness run: MCP proxy: server issues unavailable: "
        "the egress proxy is not built",
        "crossguard harness run: MCP proxy: tool search of server docs refused: "
        "descriptor hash mismatch",
    ]


def test_names_and_reasons_that_do_not_fit_their_patterns_are_not_printed(proxy_dir: str) -> None:
    _write_status(
        proxy_dir,
        unavailable=[
            {"server": "evil\nserver", "reason": "fine"},
            {"server": "sha256:abcdef123456", "reason": "fine"},
            {"server": "good", "reason": "bad\x1b[31m reason"},
        ],
        refused=[
            {"server": "good", "tool": "x y", "reason": "fine"},
            {"server": "good", "tool": "sha256:abcdef123456", "reason": "fine"},
        ],
    )
    stream = io.StringIO()
    print_status_report(proxy_dir, stream)
    assert stream.getvalue() == ""


def test_a_missing_status_file_is_reported_without_text_from_it(proxy_dir: str) -> None:
    stream = io.StringIO()
    print_status_report(proxy_dir, stream)
    assert stream.getvalue() == "crossguard harness run: MCP proxy: status file not readable\n"


def test_the_service_prints_the_report_once_the_proxy_listens(
    proxy_dir: str, workspace: str
) -> None:
    server = McpServer(
        name="issues",
        image="example/issues",
        image_digest="sha256:" + "0" * 64,
        egress=["api.github.com"],
        tools={"view_issue": "1" * 64},
    )
    write_proxy_config(_config(proxy_dir, workspace, mcp_servers=[server]))
    stream = io.StringIO()
    service = ProxyService(_spec(proxy_dir, upstream_servers=1), stderr=stream)
    service.start()
    try:
        assert stream.getvalue().splitlines() == [
            "crossguard harness run: MCP proxy: server issues unavailable: "
            "the egress proxy for containers is not built; "
            "a server with an egress list is not started"
        ]
    finally:
        service.stop()


def test_prepare_writes_proxy_json_with_the_manifest_lists(
    proxy_dir: str, git_workspace: str
) -> None:
    manifest = Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8"))
    session = SessionDir(
        path=proxy_dir,
        settings_path=os.path.join(proxy_dir, "settings.json"),
        probe_settings_path=os.path.join(proxy_dir, "settings.probe.json"),
        mcp_config_path=os.path.join(proxy_dir, "mcp.json"),
        socket_path=os.path.join(proxy_dir, "pdp.sock"),
    )
    place = find_git_place(git_workspace, environ=os.environ)
    config = prepare_proxy_session(
        session=session,
        workspace=git_workspace,
        manifest=manifest,
        manifest_digest="c" * 64,
        profile_name="default",
        root_session=ROOT,
        user_home="/home/someone",
        harness_home="/home/someone/.config/crossguard",
        git_dir=git_workspace + "/.git",
        git_common_dir=git_workspace + "/.git",
        git_place=place,
        git_path="/usr/bin/git",
        gitleaks_path=None,
        gh_path=None,
        docker_path=None,
    )
    path = os.path.join(proxy_dir, "proxy.json")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert read_proxy_config(proxy_dir) == config
    assert config.git_place == place
    assert config.protected_files == tuple(manifest.effective_protected_files())
    assert "pyproject.toml" in config.protected_files
    assert config.human_approval_paths == ("app/auth/**", "app/crypto/**")
    assert config.secret_paths == (".env", "secrets/**")
    assert [server.name for server in config.mcp_servers] == ["issues"]
    assert config.pdp_socket_path == session.socket_path
    assert config.root_session == ROOT


def test_a_session_path_whose_socket_would_be_too_long_is_refused(
    git_workspace: str,
) -> None:
    long_dir = "/tmp/" + "x" * 90
    session = SessionDir(
        path=long_dir,
        settings_path=long_dir + "/settings.json",
        probe_settings_path=long_dir + "/settings.probe.json",
        mcp_config_path=long_dir + "/mcp.json",
        socket_path=long_dir + "/pdp.sock",
    )
    with pytest.raises(HarnessError, match=r"proxy\.sock path would be"):
        prepare_proxy_session(
            session=session,
            workspace=git_workspace,
            manifest=Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8")),
            manifest_digest="c" * 64,
            profile_name="default",
            root_session=ROOT,
            user_home="/home/someone",
            harness_home="/home/someone/.config/crossguard",
            git_dir=git_workspace + "/.git",
            git_common_dir=git_workspace + "/.git",
            git_place=None,
            git_path=None,
            gitleaks_path=None,
            gh_path=None,
            docker_path=None,
        )
    assert not os.path.exists(long_dir)


def test_the_registration_is_one_relay_server_with_an_empty_environment() -> None:
    registration = proxy_registration("/py/python", "/s/dir")
    assert registration == {
        "mcpServers": {
            "crossguard": {
                "type": "stdio",
                "command": "/py/python",
                "args": ["-I", "-m", RELAY_MODULE, "--session-dir", "/s/dir"],
                "env": {},
            }
        }
    }
    assert proxy_registration_shape() == proxy_registration("<python>", "<session-dir>")


@pytest.fixture
def profile(git_workspace: str, harness_home: str, isolated_home: Path) -> SandboxProfile:
    dirs = resolve_git_dirs(git_workspace, environ={"PATH": os.environ["PATH"]})
    return build_profile(
        ProfileInputs(
            manifest=Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8")),
            manifest_digest="0" * 64,
            profile_name="default",
            platform="darwin",
            workspace_root=git_workspace,
            harness_home=harness_home,
            user_home=str(isolated_home),
            toolchain_dirs=(),
            git_dir=dirs.git_dir,
            git_common_dir=dirs.common_dir,
        )
    )


def test_session_files_hold_the_given_mcp_config_or_an_empty_one(
    harness_home: str, profile: SandboxProfile
) -> None:
    session = create_session_dir(harness_home, "t" * 32)
    write_session_files(session, profile, include_probe_variant=False)
    with open(session.mcp_config_path, encoding="utf-8") as handle:
        assert json.load(handle) == {"mcpServers": {}}
    registration = proxy_registration("/py/python", session.path)
    write_session_files(session, profile, include_probe_variant=False, mcp_config=registration)
    with open(session.mcp_config_path, encoding="utf-8") as handle:
        assert json.load(handle) == registration
    assert stat.S_IMODE(os.stat(session.mcp_config_path).st_mode) == 0o600


def test_the_registration_shape_is_part_of_the_sandbox_digest(
    profile: SandboxProfile, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = compute_digests(profile)

    def other_shape() -> dict[str, object]:
        return {"mcpServers": {"other": {}}}

    monkeypatch.setattr("crossguard_harness.settings.proxy_registration_shape", other_shape)
    after = compute_digests(profile)
    assert after.sandbox_digest != before.sandbox_digest
    assert after.expansion_digest == before.expansion_digest
