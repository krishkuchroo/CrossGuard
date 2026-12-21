"""The build-context builder: which files go in, what never does, and the limits."""

from __future__ import annotations

import io
import json
import os
import tarfile
from pathlib import Path

import pytest

from crossguard_sandbox.buildspec import assemble_context
from crossguard_sandbox.context import (
    ContextError,
    build_context,
    select_dependency_files,
)
from crossguard_sandbox.dockerfile import DEFAULT_BASE_IMAGE


def write(root: Path, path: str, text: str = "x\n") -> None:
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)


@pytest.fixture
def trees(tmp_path: Path) -> tuple[Path, Path]:
    head, default = tmp_path / "head", tmp_path / "default"
    head.mkdir()
    default.mkdir()
    return head, default


def members(tar: bytes) -> dict[str, tarfile.TarInfo]:
    with tarfile.open(fileobj=io.BytesIO(tar), mode="r:") as archive:
        return {info.name: info for info in archive}


def contents(tar: bytes) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(tar), mode="r:") as archive:
        for info in archive:
            handle = archive.extractfile(info) if info.isreg() else None
            if handle is not None:
                out[info.name] = handle.read()
    return out


def test_dependency_files_follow_the_head_only_where_it_changes_them(
    trees: tuple[Path, Path],
) -> None:
    head, default = trees
    write(default, "requirements.txt", "a==1\n")
    write(head, "requirements.txt", "a==1\n")
    write(default, "requirements-dev.txt", "b==1\n")
    write(head, "requirements-dev.txt", "b==2\n")
    write(head, "requirements-extra.txt", "c==1\n")
    write(default, "requirements-old.txt", "d==1\n")
    write(head, "sub/requirements-nested.txt", "e==1\n")
    write(head, "requirements.md", "not a requirements file\n")
    assert select_dependency_files(head, default) == (
        ("head", "requirements-dev.txt"),
        ("head", "requirements-extra.txt"),
        ("default", "requirements.txt"),
    )


def test_a_requirements_link_is_not_a_dependency_file(trees: tuple[Path, Path]) -> None:
    head, default = trees
    write(head, "real.txt", "x==1\n")
    os.symlink("real.txt", head / "requirements-link.txt")
    write(default, "app.py")
    assert select_dependency_files(head, default) == ()


def test_more_than_ten_dependency_files_is_refused(trees: tuple[Path, Path]) -> None:
    head, default = trees
    for index in range(11):
        write(head, f"requirements-{index}.txt")
    with pytest.raises(ContextError) as caught:
        build_context(head, default)
    assert caught.value.reason == "too_many_dependency_files"


def test_the_archive_is_two_trees_and_a_file_list_and_nothing_else(
    trees: tuple[Path, Path],
) -> None:
    head, default = trees
    write(head, "app.py", "head\n")
    write(head, "requirements.txt", "a==2\n")
    write(head, "pkg/mod.py")
    write(default, "app.py", "default\n")
    write(default, "requirements.txt", "a==1\n")
    write(head, ".git/config", "[core]\n")
    write(head, "Dockerfile", "FROM scratch\n")
    write(default, ".git/HEAD", "ref\n")
    build = build_context(head, default)
    found = members(build.tar)
    assert set(found) == {
        "src",
        "src/app.py",
        "src/requirements.txt",
        "src/pkg",
        "src/pkg/mod.py",
        "src/Dockerfile",
        "default",
        "default/app.py",
        "default/requirements.txt",
        "build.json",
    }
    assert not any(".git" in name.split("/") for name in found)
    assert "runner.py" not in found
    spec = json.loads(contents(build.tar)["build.json"])
    assert spec == {"dependency_files": [{"tree": "head", "path": "requirements.txt"}]}
    assert build.dependency_files == (("head", "requirements.txt"),)
    assert all(info.uid == 0 and info.gid == 0 and info.mtime == 0 for info in found.values())


def test_the_launcher_accepts_what_the_builder_produces(trees: tuple[Path, Path]) -> None:
    head, default = trees
    write(head, "app.py")
    write(head, "requirements.txt", "a==2\n")
    write(default, "app.py")
    write(default, "requirements.txt", "a==1\n")
    (head / "tool.sh").write_text("#!/bin/sh\n")
    (head / "tool.sh").chmod(0o755)
    os.symlink("app.py", head / "alias.py")
    out = assemble_context(
        build_context(head, default).tar, base_image=DEFAULT_BASE_IMAGE, max_bytes=10_000_000
    )
    found = members(out)
    assert found["src/tool.sh"].mode == 0o755
    assert found["src/app.py"].mode == 0o644
    assert found["src/alias.py"].issym()
    assert "Dockerfile" in found


def test_links_are_never_followed_and_out_of_tree_ones_are_skipped_and_counted(
    trees: tuple[Path, Path], tmp_path: Path
) -> None:
    head, default = trees
    outside = tmp_path / "outside"
    outside.mkdir()
    marker = "RUNTIME-MARKER-do-not-pack"
    (outside / "secret.txt").write_text(marker)
    write(head, "app.py")
    write(default, "app.py")
    write(head, "sub/real.py")
    os.symlink(str(outside / "secret.txt"), head / "abs_link")
    os.symlink("../../outside/secret.txt", head / "sub" / "up_link")
    os.symlink(str(outside), head / "dir_link")
    os.symlink("../outside", head / "rel_dir_link")
    os.symlink("real.py", head / "sub" / "good_link")
    os.symlink("nowhere", head / "dangling")
    build = build_context(head, default)
    found = members(build.tar)
    assert marker.encode() not in build.tar
    assert build.skipped_links == 4
    assert found["src/sub/good_link"].issym()
    assert found["src/sub/good_link"].linkname == "real.py"
    assert found["src/dangling"].issym()
    for name in ("src/abs_link", "src/sub/up_link", "src/dir_link", "src/rel_dir_link"):
        assert name not in found
    assert not any(name.startswith("src/dir_link/") for name in found)


def test_the_member_limit_raises_naming_only_the_limit(trees: tuple[Path, Path]) -> None:
    head, default = trees
    for index in range(10):
        write(head, f"f{index}.py")
    with pytest.raises(ContextError) as caught:
        build_context(head, default, max_members=5)
    assert str(caught.value) == "too_many_members"
    assert "f0" not in str(caught.value)


def test_the_byte_limit_raises(trees: tuple[Path, Path]) -> None:
    head, default = trees
    write(head, "big.bin", "x" * 100)
    write(default, "big.bin", "x" * 100)
    with pytest.raises(ContextError) as caught:
        build_context(head, default, max_bytes=150)
    assert caught.value.reason == "too_large"


def test_the_limits_pass_when_the_trees_fit(trees: tuple[Path, Path]) -> None:
    head, default = trees
    write(head, "a.py", "x" * 50)
    write(default, "a.py", "x" * 50)
    assert build_context(head, default, max_bytes=100, max_members=10).tar


def test_a_missing_tree_is_refused(trees: tuple[Path, Path], tmp_path: Path) -> None:
    head, _ = trees
    with pytest.raises(ContextError) as caught:
        build_context(head, tmp_path / "absent")
    assert caught.value.reason == "not_a_directory"


def test_a_member_name_with_a_backslash_is_refused(trees: tuple[Path, Path]) -> None:
    head, default = trees
    write(head, "a\\b.py")
    with pytest.raises(ContextError) as caught:
        build_context(head, default)
    assert caught.value.reason == "bad_member_name"
