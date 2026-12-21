"""The container launcher builds exactly the D-10 argument list and refuses what it must (D-10)."""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import cast

import pytest

from crossguard_contracts import McpMount, McpServer
from crossguard_harness.upstream import (
    UpstreamEvent,
    UpstreamPool,
    UpstreamUnavailable,
    descriptor_hash,
    hash_tool_json,
)
from crossguard_harness.upstream_launcher import (
    CREDENTIAL_STORE_NAMES,
    DockerLauncher,
    build_docker_argv,
    check_mount,
    credential_store_paths,
    docker_environment,
)

from .conftest import ECHO_TOOL

DIGEST = "sha256:" + "a" * 64
IMAGE = "ghcr.io/org/server"
DOCKER = "/opt/docker/bin/docker"


def _server(
    mounts: list[McpMount] | None = None, *, image: str = IMAGE, egress: list[str] | None = None
) -> McpServer:
    return McpServer(
        name="files",
        image=image,
        image_digest=DIGEST,
        mounts=mounts or [],
        egress=egress or [],
        tools={},
    )


def _mount(source: Path | str, target: str = "/data", *, read_only: bool = True) -> McpMount:
    return McpMount(source=str(source), target=target, read_only=read_only)


def _refused(server: McpServer, roots: tuple[str, ...] = ()) -> str:
    with pytest.raises(UpstreamUnavailable) as caught:
        build_docker_argv(DOCKER, server, forbidden_roots=roots)
    return caught.value.reason


def test_the_argument_list_is_exactly_the_documented_one(tmp_path: Path) -> None:
    a = tmp_path / "a"
    b = tmp_path / "b"
    a.mkdir()
    b.mkdir()
    server = _server([_mount(a, "/data"), _mount(b, "/out", read_only=False)])
    argv = build_docker_argv(DOCKER, server, forbidden_roots=())
    a_real, b_real = os.path.realpath(a), os.path.realpath(b)
    assert argv == [
        DOCKER,
        "run",
        "--rm",
        "-i",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "256",
        "--mount",
        f"type=bind,source={a_real},target=/data,readonly",
        "--mount",
        f"type=bind,source={b_real},target=/out",
        f"{IMAGE}@{DIGEST}",
    ]


def test_a_server_without_mounts_has_no_mount_arguments() -> None:
    argv = build_docker_argv(DOCKER, _server(), forbidden_roots=())
    assert "--mount" not in argv
    assert argv[-1] == f"{IMAGE}@{DIGEST}"


@pytest.mark.parametrize("bad", ["relative/dir", "dir"])
def test_a_relative_source_is_refused(bad: str) -> None:
    assert "absolute" in _refused(_server([_mount(bad)]))


def test_a_missing_source_is_refused(tmp_path: Path) -> None:
    assert "does not exist" in _refused(_server([_mount(tmp_path / "nope")]))


@pytest.mark.parametrize("char", [",", "=", '"', "\n", "\x07"])
def test_a_source_with_a_field_separator_or_control_character_is_refused(
    tmp_path: Path, char: str
) -> None:
    odd = tmp_path / f"a{char}b"
    odd.mkdir()
    assert "comma" in _refused(_server([_mount(odd)]))


@pytest.mark.parametrize("target", ["/da,ta", "/a=b", '/q"q', "/n\nl", "relative"])
def test_a_bad_target_is_refused(tmp_path: Path, target: str) -> None:
    src = tmp_path / "src"
    src.mkdir()
    _refused(_server([_mount(src, target)]))


def test_the_filesystem_root_is_refused() -> None:
    assert "root" in _refused(_server([_mount("/")]))


def test_a_source_that_is_contains_or_lies_inside_a_forbidden_root_is_refused(
    tmp_path: Path,
) -> None:
    home = tmp_path / "userhome"
    forbidden = home / ".config" / "crossguard"
    (forbidden / "inside").mkdir(parents=True)
    git_dir = tmp_path / "repo" / ".git"
    git_common = tmp_path / "main" / ".git"
    git_dir.mkdir(parents=True)
    git_common.mkdir(parents=True)
    ssh = home / ".ssh"
    ssh.mkdir()
    roots = (str(forbidden), str(git_dir), str(git_common), *credential_store_paths(str(home)))
    for source in (forbidden, forbidden / "inside", home, git_dir, git_common, ssh):
        assert "credential store" in _refused(_server([_mount(source)]), roots), source


def test_a_source_symlinked_to_a_credential_store_is_refused(tmp_path: Path) -> None:
    home = tmp_path / "userhome"
    (home / ".aws").mkdir(parents=True)
    link = tmp_path / "innocent"
    link.symlink_to(home / ".aws")
    roots = credential_store_paths(str(home))
    assert "credential store" in _refused(_server([_mount(link)]), roots)


def test_an_unrelated_source_is_accepted_beside_the_forbidden_roots(tmp_path: Path) -> None:
    home = tmp_path / "userhome"
    home.mkdir()
    other = tmp_path / "work"
    other.mkdir()
    check = check_mount(_mount(other), forbidden_roots=credential_store_paths(str(home)))
    assert check.endswith(",target=/data,readonly")


def test_the_credential_store_list_is_rooted_at_the_given_home() -> None:
    paths = credential_store_paths("/home/u")
    assert len(paths) == len(CREDENTIAL_STORE_NAMES)
    assert "/home/u/.ssh" in paths
    assert "/home/u/.config/gh" in paths
    assert "/home/u/Library/Keychains" in paths


@pytest.mark.parametrize(
    "image",
    ["org/x:1.0", "org/x@sha256:" + "b" * 64, "Org/X", "-org/x", "org//x", "org/x ", "a" * 300],
)
def test_image_references_with_a_tag_digest_upper_case_or_dash_are_refused(image: str) -> None:
    assert "image reference" in _refused(_server(image=image))


@pytest.mark.parametrize("image", ["org/x", "ghcr.io/org/server", "localhost:5000/x", "x"])
def test_plain_repository_paths_are_accepted(image: str) -> None:
    assert build_docker_argv(DOCKER, _server(image=image), forbidden_roots=())[-1].startswith(image)


class RecordingPopen:
    def __init__(self) -> None:
        self.calls: list[tuple[list[str], dict[str, object]]] = []

    def __call__(self, argv: list[str], **kwargs: object) -> subprocess.Popen[bytes]:
        self.calls.append((argv, kwargs))
        return subprocess.Popen(["/usr/bin/true"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)


def _launcher(
    popen: RecordingPopen, docker: str | None = DOCKER, environ: Mapping[str, str] | None = None
) -> DockerLauncher:
    return DockerLauncher(docker, forbidden_roots=(), environ=environ or {}, popen=popen)


def test_a_server_with_an_egress_list_is_never_started() -> None:
    popen = RecordingPopen()
    with pytest.raises(UpstreamUnavailable) as caught:
        _launcher(popen).start(_server(egress=["api.example.com"]))
    assert caught.value.reason == (
        "the egress proxy for containers is not built; a server with an egress list is not started"
    )
    assert popen.calls == []


def test_without_docker_every_server_is_unavailable_and_nothing_is_exposed() -> None:
    popen = RecordingPopen()
    events: list[UpstreamEvent] = []
    servers = [_server(), _server().model_copy(update={"name": "other"})]
    pool = UpstreamPool.start(servers, _launcher(popen, docker=None), on_event=events.append)
    assert pool.tools() == []
    assert [(e.kind, e.server) for e in events] == [
        ("upstream_unavailable", "files"),
        ("upstream_unavailable", "other"),
    ]
    assert {e.detail for e in events} == {
        "docker was not found on PATH entries outside the workspace"
    }
    assert popen.calls == []


def test_docker_gets_a_minimal_environment_and_an_argument_list(tmp_path: Path) -> None:
    popen = RecordingPopen()
    environ = {
        "PATH": "/workspace/bin",
        "HOME": "/home/u",
        "GH_TOKEN": "ghp_SECRET",
        "GITHUB_TOKEN": "ghp_SECRET",
        "SSH_AUTH_SOCK": "/tmp/agent.sock",
        "DOCKER_HOST": "unix:///run/docker.sock",
        "ANTHROPIC_API_KEY": "key",
    }
    process = _launcher(popen, environ=environ).start(_server())
    process.kill()
    argv, kwargs = popen.calls[0]
    assert isinstance(argv, list)
    env = cast("dict[str, str]", kwargs["env"])
    assert set(env) == {"PATH", "HOME", "DOCKER_HOST"}
    assert env["PATH"] == os.defpath + os.pathsep + "/opt/docker/bin"
    assert "ghp_SECRET" not in json.dumps(env)
    assert kwargs["stderr"] == subprocess.DEVNULL
    assert kwargs["start_new_session"] is True
    assert kwargs["stdin"] == subprocess.PIPE
    assert kwargs["stdout"] == subprocess.PIPE


def test_the_docker_environment_omits_names_that_are_not_set() -> None:
    assert docker_environment({}, DOCKER) == {"PATH": os.defpath + os.pathsep + "/opt/docker/bin"}


# -- the hash helper ---------------------------------------------------------------------


def test_the_hash_helper_matches_the_descriptor_hash_whatever_the_key_order() -> None:
    expected = descriptor_hash(ECHO_TOOL)
    assert hash_tool_json(json.dumps(ECHO_TOOL)) == expected
    reordered = json.dumps(dict(reversed(list(ECHO_TOOL.items()))), indent=3)
    assert hash_tool_json(reordered) == expected


@pytest.mark.parametrize("text", ["[1]", '"x"', "{}", '{"name": 3}', "{not json", ""])
def test_the_hash_helper_refuses_input_that_is_not_a_tool_object(text: str) -> None:
    with pytest.raises(ValueError, match=r"."):
        hash_tool_json(text)
