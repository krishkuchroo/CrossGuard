"""The build archive validation and the launcher-owned Dockerfile.

Every hostile archive is refused by ``assemble_context`` and by ``POST /v1/build`` with 400 and
zero runtime calls. The Dockerfile is asserted as full text; no request byte reaches ``FROM``.
"""

from __future__ import annotations

import gzip
import io
import json
import secrets
import tarfile

import pytest

from crossguard_sandbox.buildspec import BuildContextError, assemble_context, runner_source
from crossguard_sandbox.config import RunLimits
from crossguard_sandbox.dockerfile import DependencyFile, render_dockerfile
from crossguard_sandbox.launcher import LauncherDeps, create_launcher_app
from crossguard_sandbox.testclient import SyncClient
from crossguard_sandbox.testing import Member, RecordingRuntime, make_tar, valid_members

BASE = "python:3.12-slim"
CAP = 10_000_000
Members = list[tuple[str, Member]]


def with_build_json(document: object) -> Members:
    return [*valid_members(), ("build.json", json.dumps(document).encode())]


def dep(tree: str, path: str) -> dict[str, str]:
    return {"tree": tree, "path": path}


HOSTILE: dict[str, Members] = {
    "dockerfile": [*valid_members(), ("Dockerfile", b"FROM attacker/image\n")],
    "runner": [*valid_members(), ("runner.py", b"print('mine')\n")],
    "outside": [*valid_members(), ("other/file", b"x")],
    "outside_dir": [*valid_members(), ("opt", None)],
    "absolute": [*valid_members(), ("/etc/passwd", b"x")],
    "parent": [*valid_members(), ("src/../../escape", b"x")],
    "parent_top": [*valid_members(), ("../escape", b"x")],
    "dot_prefix": [*valid_members(), ("./src/extra", b"x")],
    "backslash": [*valid_members(), ("src\\extra", b"x")],
    "duplicate": [*valid_members(), ("src/app.py", b"y")],
    "src_is_a_file": [("src", b"x"), ("default", None), ("default/a", b"x")],
    "no_default": [("src", None), ("src/a", b"x")],
    "hardlink": [*valid_members(), ("src/h", ("hardlink", "src/app.py"))],
    "fifo": [*valid_members(), ("src/f", ("fifo", ""))],
    "symlink_absolute": [*valid_members(), ("src/l", ("symlink", "/etc/passwd"))],
    "symlink_up": [*valid_members(), ("src/l", ("symlink", "../default/app.py"))],
    "symlink_far_up": [*valid_members(), ("src/d/l", ("symlink", "../../../x"))],
    "symlink_down_then_up": [*valid_members(), ("src/l", ("symlink", "d/../../x"))],
    "symlink_empty": [*valid_members(), ("src/l", ("symlink", ""))],
    "beneath_link": [
        *valid_members(),
        ("src/ln", ("symlink", "app.py")),
        ("src/ln/inner", b"x"),
    ],
    "beneath_link_late": [
        *valid_members(),
        ("src/ln/inner", b"x"),
        ("src/ln", ("symlink", ".")),
    ],
    "two_build_json": [*with_build_json({}), ("build.json", b"{}")],
    "build_json_dir": [*valid_members(), ("build.json", None)],
    "build_json_array": with_build_json([]),
    "build_json_unknown_key": with_build_json({"base_image": "evil", "dependency_files": []}),
    "build_json_unknown_entry_key": with_build_json(
        {"dependency_files": [{"tree": "head", "path": "requirements.txt", "extra": 1}]}
    ),
    "bad_tree": with_build_json({"dependency_files": [dep("other", "requirements.txt")]}),
    "path_parent": with_build_json({"dependency_files": [dep("head", "../requirements.txt")]}),
    "path_inner_parent": with_build_json(
        {"dependency_files": [dep("head", "a/../requirements.txt")]}
    ),
    "path_absolute": with_build_json({"dependency_files": [dep("head", "/etc/requirements.txt")]}),
    "path_newline": with_build_json(
        {"dependency_files": [dep("head", "requirements.txt\nRUN evil")]}
    ),
    "path_space": with_build_json({"dependency_files": [dep("head", "requirements.txt x")]}),
    "path_semicolon": with_build_json({"dependency_files": [dep("head", "requirements.txt;id")]}),
    "path_leading_dash": with_build_json(
        {"dependency_files": [dep("head", "-r/requirements.txt")]}
    ),
    "path_not_requirements": with_build_json({"dependency_files": [dep("head", "setup.py")]}),
    "path_double_slash": with_build_json(
        {"dependency_files": [dep("head", "a//requirements.txt")]}
    ),
    "path_missing_file": with_build_json(
        {"dependency_files": [dep("head", "absent/requirements.txt")]}
    ),
    "too_many_dependencies": with_build_json(
        {"dependency_files": [dep("head", "requirements.txt")] * 11}
    ),
    "build_json_not_json": [*valid_members(), ("build.json", b"{nope")],
}


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_hostile_archives_are_refused_with_zero_runtime_calls(name: str) -> None:
    body = make_tar(HOSTILE[name])
    with pytest.raises(BuildContextError):
        assemble_context(body, base_image=BASE, max_bytes=CAP)
    token = secrets.token_hex(24)
    runtime = RecordingRuntime()
    client = SyncClient(
        create_launcher_app(LauncherDeps(token=token.encode(), runtime=runtime, limits=RunLimits()))
    )
    response = client.post(
        "/v1/build",
        content=body,
        headers={"authorization": f"Bearer {token}", "content-type": "application/x-tar"},
    )
    assert response.status_code == 400
    assert response.json() == {"status": "error", "reason": "bad_context"}
    assert runtime.calls == 0


def test_compressed_and_garbage_archives_are_refused() -> None:
    plain = make_tar(valid_members())
    for body in (gzip.compress(plain), b"not a tar", b"", plain[:700]):
        with pytest.raises(BuildContextError):
            assemble_context(body, base_image=BASE, max_bytes=CAP)


def test_a_context_over_the_byte_budget_is_refused() -> None:
    with pytest.raises(BuildContextError) as raised:
        assemble_context(make_tar(valid_members()), base_image=BASE, max_bytes=10)
    assert raised.value.reason == "too_large"


def test_error_reasons_never_carry_a_member_name() -> None:
    canary = secrets.token_hex(8)
    members: Members = [*valid_members(), (f"elsewhere/{canary}", b"x")]
    with pytest.raises(BuildContextError) as raised:
        assemble_context(make_tar(members), base_image=BASE, max_bytes=CAP)
    assert canary not in str(raised.value)
    assert canary not in raised.value.reason


def names_and_data(tar_bytes: bytes) -> dict[str, bytes | str]:
    found: dict[str, bytes | str] = {}
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tar:
        for info in tar:
            if info.issym():
                found[info.name] = "-> " + info.linkname
            elif info.isreg():
                handle = tar.extractfile(info)
                assert handle is not None
                found[info.name] = handle.read()
            else:
                found[info.name] = b""
    return found


def test_an_accepted_archive_becomes_trees_plus_the_launchers_own_files() -> None:
    members: Members = [
        *valid_members(),
        ("src/ln", ("symlink", "app.py")),
        ("src/sub", None),
        ("src/sub/up", ("symlink", "../app.py")),
        (
            "build.json",
            json.dumps({"dependency_files": [dep("default", "requirements.txt")]}).encode(),
        ),
    ]
    out = assemble_context(make_tar(members), base_image=BASE, max_bytes=CAP)
    found = names_and_data(out)
    assert set(found) == {
        "src",
        "src/app.py",
        "src/requirements.txt",
        "src/ln",
        "src/sub",
        "src/sub/up",
        "default",
        "default/app.py",
        "default/requirements.txt",
        "Dockerfile",
        "runner.py",
    }
    assert found["src/ln"] == "-> app.py"
    assert found["src/sub/up"] == "-> ../app.py"
    assert found["src/app.py"] == b"print('head')\n"
    assert found["runner.py"] == runner_source()
    assert (
        found["Dockerfile"]
        == render_dockerfile(
            BASE, [DependencyFile(tree="default", path="requirements.txt")]
        ).encode()
    )
    assert b"build.json" not in found


EMPTY_DOCKERFILE = """FROM python:3.12-slim
RUN apt-get update \\
    && apt-get install -y --no-install-recommends git \\
    && rm -rf /var/lib/apt/lists/*
ENV PIP_DISABLE_PIP_VERSION_CHECK=1
COPY src/ /src/
COPY default/ /default/
COPY runner.py /opt/crossguard/runner.py
USER 65534:65534
"""


def test_rendered_dockerfile_with_no_dependencies_is_this_text() -> None:
    assert render_dockerfile("python:3.12-slim", []) == EMPTY_DOCKERFILE


def test_rendered_dockerfile_for_two_dependency_lists_is_this_text() -> None:
    first = render_dockerfile(
        "python:3.12-slim",
        [DependencyFile(tree="default", path="requirements.txt")],
    )
    assert first == (
        EMPTY_DOCKERFILE.replace(
            "USER 65534:65534\n",
            'RUN ["pip", "install", "--no-cache-dir", "-r", "/default/requirements.txt"]\n'
            "USER 65534:65534\n",
        )
    )
    second = render_dockerfile(
        "python:3.12-slim@sha256:" + "ab" * 32,
        [
            DependencyFile(tree="head", path="api/requirements-dev.txt"),
            DependencyFile(tree="default", path="requirements.txt"),
        ],
    )
    assert (
        second
        == f"""FROM python:3.12-slim@sha256:{"ab" * 32}
RUN apt-get update \\
    && apt-get install -y --no-install-recommends git \\
    && rm -rf /var/lib/apt/lists/*
ENV PIP_DISABLE_PIP_VERSION_CHECK=1
COPY src/ /src/
COPY default/ /default/
COPY runner.py /opt/crossguard/runner.py
RUN ["pip", "install", "--no-cache-dir", "-r", "/src/api/requirements-dev.txt"]
RUN ["pip", "install", "--no-cache-dir", "-r", "/default/requirements.txt"]
USER 65534:65534
"""
    )


@pytest.mark.parametrize(
    "image",
    ["", "Python:3.12", "python:3.12\nRUN evil", "-flag", "a b", "python:3.12 AS x", "x" * 300],
)
def test_the_base_image_must_match_its_pattern(image: str) -> None:
    with pytest.raises(ValueError):
        render_dockerfile(image, [])


def test_no_request_byte_changes_the_from_line() -> None:
    from_line = f"FROM {BASE}"
    variants: list[object] = [
        {},
        {"dependency_files": [dep("head", "requirements.txt")]},
        {"dependency_files": [dep("default", "requirements.txt"), dep("head", "requirements.txt")]},
    ]
    for document in variants:
        out = assemble_context(make_tar(with_build_json(document)), base_image=BASE, max_bytes=CAP)
        dockerfile = names_and_data(out)["Dockerfile"]
        assert isinstance(dockerfile, bytes)
        text = dockerfile.decode()
        assert text.splitlines()[0] == from_line
        assert text.count("FROM ") == 1
    for name in ("dockerfile", "build_json_unknown_key"):
        with pytest.raises(BuildContextError):
            assemble_context(make_tar(HOSTILE[name]), base_image=BASE, max_bytes=CAP)
