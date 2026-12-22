"""The cache: where things are, and that a failure leaves nothing half written."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import NoReturn

import pytest

from crossguard_eval import cache
from crossguard_eval.cache import (
    CacheLayout,
    replace_dir,
    resolve_cache_root,
    resolve_results_dir,
    staging_dir,
    write_atomic,
)
from crossguard_eval.errors import CacheError

COMMIT = "a" * 40


def test_the_layout(tmp_path: Path) -> None:
    layout = CacheLayout(tmp_path)
    source = tmp_path / "sources" / "some-suite" / COMMIT
    assert layout.git_home == tmp_path / "git-home"
    assert layout.source_dir("some-suite", COMMIT) == source
    assert layout.tree_dir("some-suite", COMMIT) == source / "tree"
    assert layout.record_path("some-suite", COMMIT) == source / "fetch-record.json"
    cases = tmp_path / "cases" / "some-suite" / COMMIT
    assert layout.cases_dir("some-suite", COMMIT) == cases
    assert layout.cases_path("some-suite", COMMIT) == cases / "cases.jsonl"


def test_the_root_comes_from_the_option_then_the_variable_then_the_source_tree() -> None:
    environ = {"CROSSGUARD_EVAL_CACHE": "/from/variable"}
    assert resolve_cache_root(Path("/from/option"), environ) == Path("/from/option")
    assert resolve_cache_root(None, environ) == Path("/from/variable")
    source_tree = Path(cache.__file__).resolve().parents[2]
    assert source_tree.name == "eval"
    assert resolve_cache_root(None, {}) == source_tree / ".cache"
    assert resolve_cache_root(None, {"CROSSGUARD_EVAL_CACHE": ""}) == source_tree / ".cache"


def test_a_relative_root_becomes_absolute(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert resolve_cache_root(Path("somewhere"), {}).is_absolute()


def test_without_option_variable_and_source_tree_there_is_no_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cache, "__file__", str(tmp_path / "lib/site/crossguard_eval/cache.py"))
    with pytest.raises(CacheError, match="CROSSGUARD_EVAL_CACHE"):
        resolve_cache_root(None, {})


def test_the_results_directory_comes_from_the_option_or_the_source_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert resolve_results_dir(Path("/from/option")) == Path("/from/option")
    source_tree = Path(cache.__file__).resolve().parents[2]
    assert resolve_results_dir(None) == source_tree / "results"
    monkeypatch.chdir(tmp_path)
    assert resolve_results_dir(Path("somewhere")) == Path.cwd() / "somewhere"
    monkeypatch.setattr(cache, "__file__", str(tmp_path / "lib/site/crossguard_eval/cache.py"))
    with pytest.raises(CacheError, match="--results-dir"):
        resolve_results_dir(None)


def test_write_atomic_flushes_the_file_then_renames_it_then_flushes_the_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    steps: list[str] = []
    fsync, replace = os.fsync, Path.replace

    def record_fsync(handle: int) -> None:
        is_dir = stat.S_ISDIR(os.fstat(handle).st_mode)
        # A file that was not handed to the system yet would be flushed empty.
        steps.append("directory" if is_dir else f"file of {os.fstat(handle).st_size} bytes")
        fsync(handle)

    def record_replace(self: Path, target: Path) -> Path:
        steps.append("rename")
        return replace(self, target)

    monkeypatch.setattr(os, "fsync", record_fsync)
    monkeypatch.setattr(Path, "replace", record_replace)
    write_atomic(tmp_path / "file.json", b"new")
    assert steps == ["file of 3 bytes", "rename", "directory"]


def test_write_atomic_replaces_the_file(tmp_path: Path) -> None:
    path = tmp_path / "new" / "file.json"
    write_atomic(path, b"old")
    write_atomic(path, b"new")
    assert path.read_bytes() == b"new"
    assert path.stat().st_mode & 0o777 == 0o644
    assert list(path.parent.iterdir()) == [path]


def test_an_exception_in_write_atomic_leaves_the_old_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "file.json"
    write_atomic(path, b"old")

    def fail(*args: object) -> NoReturn:
        raise RuntimeError("stopped")

    monkeypatch.setattr(os, "fchmod", fail)
    with pytest.raises(RuntimeError):
        write_atomic(path, b"new")
    assert path.read_bytes() == b"old"
    assert list(tmp_path.iterdir()) == [path]


def test_an_exception_in_a_staging_directory_removes_it(tmp_path: Path) -> None:
    parent = tmp_path / "parent"
    with pytest.raises(RuntimeError), staging_dir(parent) as staged:
        assert staged.parent == parent
        assert staged.name.startswith(".staging-")
        (staged / "file").write_text("x")
        raise RuntimeError("stopped")
    assert list(parent.iterdir()) == []


def test_replace_dir_puts_the_new_directory_in_place_of_the_old_one(tmp_path: Path) -> None:
    final = tmp_path / "parent" / "final"
    for name in ("first", "second"):
        with staging_dir(final.parent) as staged:
            (staged / name).write_text(name)
            replace_dir(staged, final)
        assert [path.name for path in final.iterdir()] == [name]
        assert list(final.parent.iterdir()) == [final]
