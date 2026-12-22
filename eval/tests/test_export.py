"""The exporter: which paths, modes and sizes it writes, and the digest of what it wrote."""

from __future__ import annotations

import hashlib
import stat
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

import pytest

from crossguard_eval.errors import DataError, EvalError
from crossguard_eval.export import (
    ExportLimits,
    digest_tree,
    export_tree,
    safe_path,
    tree_digest,
    write_file,
)
from crossguard_eval.git import BareRepository, GitClient, TreeEntry

type Content = bytes | tuple[str, bytes] | None
type MakeRemote = Callable[[str, Sequence[Mapping[str, Content]]], list[str]]
type Fetched = Callable[[Mapping[str, Content]], tuple[BareRepository, str]]

REPO = "some-owner/some-name"


def expected_digest(files: Mapping[str, bytes]) -> str:
    """The digest of the manifest, written out here and not taken from the code under test."""
    lines = [
        hashlib.sha256(data).hexdigest().encode() + b"  " + path.encode() + b"\n"
        for path, data in sorted(files.items(), key=lambda item: item[0].encode())
    ]
    return hashlib.sha256(b"".join(lines)).hexdigest()


@pytest.fixture
def fetched(tmp_path: Path, git_client: GitClient, make_remote: MakeRemote) -> Fetched:
    """A repository with one fetched commit that holds the given files."""

    def fetch(files: Mapping[str, Content]) -> tuple[BareRepository, str]:
        [commit] = make_remote(REPO, [files])
        repository = git_client.new_repository(tmp_path / "repo.git", REPO)
        repository.fetch_commit(commit)
        return repository, commit

    return fetch


# --- paths ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["a/b.py", "a b/é.py", ".gitignore", "a/..b", "a/.github/x"])
def test_an_ordinary_path_passes(path: str) -> None:
    assert safe_path(path.encode()) == path


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"/a",
        b"../a",
        b"a/../b",
        b"a/..",
        b"a//b",
        b"a/",
        b"./a",
        b".git/config",
        b"a/.GIT/x",
        b"a\0b",
        b"a\nb",
        b"a\x7fb",
        b"a\\b",
        b"a\xff",
    ],
)
def test_a_path_that_could_leave_the_export_or_confuse_the_manifest_is_refused(raw: bytes) -> None:
    with pytest.raises(DataError):
        safe_path(raw)


def test_a_refused_path_stops_the_export_before_anything_is_written(
    tmp_path: Path, fetched: Fetched
) -> None:
    repository, commit = fetched({"a.txt": b"a\n", "line\nbreak.txt": b"b\n"})
    with pytest.raises(DataError):
        export_tree(repository, commit, [], tmp_path / "out")
    assert not (tmp_path / "out").exists()


# --- modes ---------------------------------------------------------------------------------------


def test_links_and_submodules_are_skipped_and_no_file_is_executable(
    tmp_path: Path, fetched: Fetched
) -> None:
    repository, commit = fetched(
        {
            "a.txt": b"a\n",
            "bin/run.sh": ("100755", b"#!/bin/sh\n"),
            "link": ("120000", b"/etc/passwd"),
            "module": ("160000", b"1" * 40),
        }
    )
    out = tmp_path / "out"
    stats = export_tree(repository, commit, [], out)

    written = {str(path.relative_to(out)): path for path in out.rglob("*") if not path.is_dir()}
    assert set(written) == {"a.txt", "bin/run.sh"}
    for path in written.values():
        mode = path.lstat().st_mode
        assert stat.S_ISREG(mode)
        assert stat.S_IMODE(mode) == 0o644
    assert (stats.skipped_symlinks, stats.skipped_submodules) == (1, 1)
    assert stats.file_count == 2
    assert stats.total_bytes == len(b"a\n") + len(b"#!/bin/sh\n")


@pytest.mark.parametrize(
    "entries",
    [
        [TreeEntry("100664", "blob", "1" * 40, b"a.txt")],
        [TreeEntry("100644", "blob", "1" * 40, b"a.txt")] * 2,
    ],
    ids=["unknown mode", "path listed twice"],
)
def test_a_listing_that_git_would_not_write_is_refused(
    tmp_path: Path, fetched: Fetched, monkeypatch: pytest.MonkeyPatch, entries: list[TreeEntry]
) -> None:
    repository, commit = fetched({"a.txt": b"a\n"})

    def listing(self: BareRepository, commit: str, paths: Sequence[str] = ()) -> list[TreeEntry]:
        return entries

    monkeypatch.setattr(BareRepository, "list_tree", listing)
    with pytest.raises(DataError):
        export_tree(repository, commit, [], tmp_path / "out")
    assert not (tmp_path / "out").exists()


# --- caps ----------------------------------------------------------------------------------------

THREE_FILES: Mapping[str, Content] = {"a": b"12345", "b": b"123", "c": b"123"}


@pytest.mark.parametrize(
    "limits",
    [ExportLimits(max_file_bytes=5), ExportLimits(max_total_bytes=11), ExportLimits(max_files=3)],
    ids=["file size", "total size", "file count"],
)
def test_an_export_of_exactly_the_limit_is_accepted(
    tmp_path: Path, fetched: Fetched, limits: ExportLimits
) -> None:
    repository, commit = fetched(THREE_FILES)
    stats = export_tree(repository, commit, [], tmp_path / "out", limits)
    assert (stats.file_count, stats.total_bytes) == (3, 11)


@pytest.mark.parametrize(
    "limits",
    [ExportLimits(max_file_bytes=4), ExportLimits(max_total_bytes=10), ExportLimits(max_files=2)],
    ids=["file size", "total size", "file count"],
)
def test_one_over_the_limit_is_refused_and_nothing_is_written(
    tmp_path: Path, fetched: Fetched, limits: ExportLimits
) -> None:
    repository, commit = fetched(THREE_FILES)
    with pytest.raises(DataError):
        export_tree(repository, commit, [], tmp_path / "out", limits)
    assert not (tmp_path / "out").exists()


def test_too_many_files_are_refused_before_their_contents_are_fetched(
    tmp_path: Path, fetched: Fetched
) -> None:
    repository, commit = fetched(THREE_FILES)
    with pytest.raises(DataError):
        export_tree(repository, commit, [], tmp_path / "out", ExportLimits(max_files=2))
    with pytest.raises(EvalError):
        repository.blob_sizes([repository.list_tree(commit)[0].oid])


# --- writing -------------------------------------------------------------------------------------


def test_a_second_write_to_the_same_path_is_refused(tmp_path: Path) -> None:
    write_file(tmp_path, "a/b.txt", b"first")
    with pytest.raises(DataError):
        write_file(tmp_path, "a/b.txt", b"second")
    assert (tmp_path / "a/b.txt").read_bytes() == b"first"


def test_two_paths_that_are_one_file_on_this_file_system_are_refused(tmp_path: Path) -> None:
    write_file(tmp_path, "Name.txt", b"first")
    if (tmp_path / "name.txt").exists():
        with pytest.raises(DataError):
            write_file(tmp_path, "name.txt", b"second")
        assert (tmp_path / "Name.txt").read_bytes() == b"first"
    else:
        write_file(tmp_path, "name.txt", b"second")
        assert (tmp_path / "Name.txt").read_bytes() == b"first"


def test_a_file_cannot_also_be_a_directory(tmp_path: Path) -> None:
    write_file(tmp_path, "a", b"file")
    with pytest.raises(DataError):
        write_file(tmp_path, "a/b", b"below a file")
    with pytest.raises(DataError):
        write_file(tmp_path, "a/b/c", b"further below a file")


def test_a_path_outside_the_directory_is_not_written(tmp_path: Path) -> None:
    with pytest.raises(DataError):
        write_file(tmp_path / "out", "../a.txt", b"x")
    assert not (tmp_path / "a.txt").exists()


# --- wanted paths --------------------------------------------------------------------------------


def test_only_the_wanted_paths_are_exported(tmp_path: Path, fetched: Fetched) -> None:
    repository, commit = fetched({"a/x": b"x", "a/y/z": b"z", "ab": b"no", "LICENSE": b"terms"})
    out = tmp_path / "out"
    stats = export_tree(repository, commit, ["a/", "LICENSE"], out)
    files = {"a/x": b"x", "a/y/z": b"z", "LICENSE": b"terms"}
    assert stats.tree_sha256 == expected_digest(files)
    assert {str(p.relative_to(out)) for p in out.rglob("*") if p.is_file()} == set(files)


@pytest.mark.parametrize("path", ["missing", "a", "*"])
def test_a_wanted_path_that_matches_nothing_is_refused(
    tmp_path: Path, fetched: Fetched, path: str
) -> None:
    repository, commit = fetched({"ab": b"1", "b": b"2"})
    with pytest.raises(DataError):
        export_tree(repository, commit, ["b", path], tmp_path / "out")
    assert not (tmp_path / "out").exists()


# --- digest --------------------------------------------------------------------------------------


def test_the_manifest_is_sorted_by_the_bytes_of_the_path(tmp_path: Path, fetched: Fetched) -> None:
    files = {"a-b": b"1", "a.b": b"2", "a/b": b"3", "Z": b"4", "é": b"5"}
    ordered = ["Z", "a-b", "a.b", "a/b", "é"]
    manifest = "".join(f"{hashlib.sha256(files[p]).hexdigest()}  {p}\n" for p in ordered)
    expected = hashlib.sha256(manifest.encode()).hexdigest()

    digests = {path: hashlib.sha256(files[path]).hexdigest() for path in reversed(ordered)}
    assert tree_digest(digests) == expected
    repository, commit = fetched(files)
    assert export_tree(repository, commit, [], tmp_path / "out").tree_sha256 == expected


def test_the_digest_of_a_directory_is_the_digest_of_its_export(
    tmp_path: Path, fetched: Fetched
) -> None:
    repository, commit = fetched({"a.txt": b"one\n", "same.txt": b"one\n", "b/c.bin": b"\0\xff"})
    out = tmp_path / "out"
    stats = export_tree(repository, commit, [], out)
    assert digest_tree(out) == (stats.tree_sha256, 3, 10)

    (out / "b/c.bin").write_bytes(b"\0\xfe")
    assert digest_tree(out)[0] != stats.tree_sha256


def test_a_link_in_the_directory_is_refused(tmp_path: Path) -> None:
    out = tmp_path / "out"
    write_file(out, "a.txt", b"a")
    (out / "b.txt").symlink_to(out / "a.txt")
    with pytest.raises(DataError):
        digest_tree(out)


def test_a_linked_or_missing_directory_has_no_digest(tmp_path: Path) -> None:
    with pytest.raises(DataError):
        digest_tree(tmp_path / "missing")
    write_file(tmp_path / "out", "a.txt", b"a")
    (tmp_path / "link").symlink_to(tmp_path / "out")
    with pytest.raises(DataError):
        digest_tree(tmp_path / "link")
