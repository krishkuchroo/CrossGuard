"""Tarball extraction limits and the download redirect hop. Archives are built at runtime."""

from __future__ import annotations

import errno
import gzip
import hashlib
import io
import logging
import os
import secrets
import shutil
import subprocess
import sys
import tarfile
import zlib
from collections.abc import Buffer, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import crossguard_api.github_client as github_client
import crossguard_api.tarball as tarball
from crossguard_api.github_auth import AppAuth
from crossguard_api.github_client import GitHubAppClient, build_http_client
from crossguard_api.github_port import (
    GitHubError,
    ReviewRefusedError,
)
from crossguard_api.tarball import (
    TreeEntry,
    extract_tarball,
)

REPO = "example-org/acme-ledger"
OTHER_REPO = "example-org/another"
SHA = "a" * 40
Member = Callable[[tarfile.TarFile], None]
Item = dict[str, object]


def _file(name: str, data: bytes = b"x") -> Member:
    def add(tar: tarfile.TarFile) -> None:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))

    return add


def _dir(name: str, mode: int = 0o755) -> Member:
    def add(tar: tarfile.TarFile) -> None:
        info = tarfile.TarInfo(name)
        info.type = tarfile.DIRTYPE
        info.mode = mode
        tar.addfile(info)

    return add


def _special(name: str, kind: bytes, target: str = "") -> Member:
    def add(tar: tarfile.TarFile) -> None:
        info = tarfile.TarInfo(name)
        info.type = kind
        info.linkname = target
        tar.addfile(info)

    return add


def _archive(members: list[Member]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for member in members:
            member(tar)
    return buffer.getvalue()


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "in" / "repo.tar.gz"
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(data)
    return path


GOOD = [_dir("org-repo-abc"), _file("org-repo-abc/a.txt", b"hello"), _dir("org-repo-abc/sub"),
        _file("org-repo-abc/sub/b.txt", b"world")]  # fmt: skip


def _item(path: str, mode: str, sha: str) -> Item:
    kind = {"040000": "tree", "160000": "commit"}.get(mode, "blob")
    return {"path": path, "mode": mode, "type": kind, "sha": sha}


def _blob(path: str, data: bytes, mode: str = "100644") -> Item:
    return _item(path, mode, hashlib.sha1(b"blob %d\x00%b" % (len(data), data)).hexdigest())


GOOD_ITEMS = [
    _blob("a.txt", b"hello"),
    _item("sub", "040000", "d" * 40),
    _blob("sub/b.txt", b"world"),
]


def _entry(data: bytes, mode: str = "100644") -> TreeEntry:
    return TreeEntry(mode, str(_blob("", data)["sha"]))


GOOD_TREE = {"a.txt": _entry(b"hello"), "sub/b.txt": _entry(b"world")}


def test_a_single_top_level_directory_becomes_dest(tmp_path: Path) -> None:
    out = tmp_path / "out" / "head"
    result = extract_tarball(_write(tmp_path, _archive(GOOD)), out, GOOD_TREE)
    assert result == out
    assert (out / "a.txt").read_bytes() == b"hello"
    assert (out / "sub" / "b.txt").read_bytes() == b"world"
    assert [p.name for p in out.parent.iterdir()] == ["head"]  # no staging directory left


@pytest.mark.parametrize(
    "bad",
    [
        _file("org-repo-abc/../x"),
        _file("../x"),
        _file("/abs/x"),
        _file("org-repo-abc/..\\x"),
        _special("org-repo-abc/link", tarfile.SYMTYPE, "../../outside"),
        _special("org-repo-abc/link", tarfile.SYMTYPE, "/etc/passwd"),
        _special("org-repo-abc/link", tarfile.SYMTYPE, ".."),
        _special("org-repo-abc/link", tarfile.SYMTYPE, "../merge_base/a.txt"),
        _special("org-repo-abc/d/link", tarfile.SYMTYPE, "../../merge_base/a.txt"),
        _special("org-repo-abc/link", tarfile.SYMTYPE, "d/../../merge_base/a.txt"),
        _special("org-repo-abc/link", tarfile.SYMTYPE, "n" * 4097),
        _special("org-repo-abc/link", tarfile.SYMTYPE, "./" * 101),
        _special("org-repo-abc/link", tarfile.SYMTYPE, "n" * 101 + "\0n"),
        _special("org-repo-abc/link", tarfile.SYMTYPE, ""),
        _special("org-repo-abc/link", tarfile.SYMTYPE, "d/../ok"),
        _file("org-repo-abc/ok/x"),
        _dir("org-repo-abc/ok"),
        _file("org-repo-abc/n\udcff"),
        _file("org-repo-abc/" + "n" * 256),
        _file("org-repo-abc/" + "/".join(["d" * 200] * 21)),
        _file("org-repo-abc/" + "a/" * 99 + "f"),
    ],
    ids=[
        "inner-dotdot",
        "leading-dotdot",
        "absolute",
        "backslash",
        "symlink-outside",
        "symlink-absolute",
        "symlink-one-level-out",
        "symlink-to-the-tree-beside",
        "symlink-to-the-tree-beside-from-a-folder",
        "symlink-out-through-a-folder",
        "symlink-too-long",
        "symlink-too-many-parts",
        "symlink-with-a-nul",
        "symlink-to-nothing",
        "symlink-that-extraction-would-repoint",
        "file-below-a-file",
        "file-and-directory",
        "not-utf-8",
        "long-name",
        "long-path",
        "deep",
    ],
)
def test_unsafe_members_are_refused_and_leave_nothing(tmp_path: Path, bad: Member) -> None:
    archive = _write(
        tmp_path, _archive([_dir("org-repo-abc"), _file("org-repo-abc/ok", b"1"), bad])
    )
    out = tmp_path / "out" / "head"
    with pytest.raises(GitHubError, match="unsafe") as caught:
        extract_tarball(archive, out, {})
    assert type(caught.value) is GitHubError
    assert list(out.parent.iterdir()) == []


@pytest.mark.parametrize(
    "members",
    [
        [*GOOD, _special("org-repo-abc/hard", tarfile.LNKTYPE, "../outside")],
        [*GOOD, _special("org-repo-abc/hard", tarfile.LNKTYPE, "org-repo-abc/a.txt")],
        [*GOOD, _special("org-repo-abc/dev", tarfile.CHRTYPE)],
        [*GOOD, _special("org-repo-abc/blk", tarfile.BLKTYPE)],
        [*GOOD, _special("org-repo-abc/pipe", tarfile.FIFOTYPE)],
        [],
        [_file("one/a"), _file("two/b")],
        [_file("a.txt", b"hello")],
    ],
    ids=[
        "hardlink-outside",
        "hardlink-inside",
        "char-device",
        "block-device",
        "fifo",
        "nothing",
        "two-top-folders",
        "no-top-folder",
    ],
)
def test_what_no_commit_can_put_in_an_archive_can_be_tried_again(
    tmp_path: Path, members: list[Member]
) -> None:
    out = tmp_path / "out" / "head"
    with pytest.raises(GitHubError) as caught:
        extract_tarball(_write(tmp_path, _archive(members)), out, GOOD_TREE)
    assert type(caught.value) is GitHubError
    assert list(out.parent.iterdir()) == []


@pytest.mark.parametrize("target", ["n" * 4097, "./" * 101, "n/" * 101], ids=len)
def test_a_link_target_that_is_slow_to_check_is_refused_before_that(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    def unexpected(_member: tarfile.TarInfo, _path: str) -> tarfile.TarInfo:
        raise AssertionError("the data filter was asked")

    # the only member: the data filter is not needed for a folder before it
    archive = _write(tmp_path, _archive([_special("r/link", tarfile.SYMTYPE, target)]))
    monkeypatch.setattr(tarfile, "data_filter", unexpected)
    with pytest.raises(GitHubError, match="link target"):
        extract_tarball(archive, tmp_path / "out" / "head", {})


def test_a_link_to_the_top_of_the_tree_is_allowed(tmp_path: Path) -> None:
    links = {"d/up": "..", "d/over": "../a.txt"}
    members = [_dir("r"), _file("r/a.txt", b"1"), _dir("r/d")]
    members += [_special(f"r/{name}", tarfile.SYMTYPE, to) for name, to in links.items()]
    tree = {name: _entry(to.encode(), "120000") for name, to in links.items()}
    tree["a.txt"] = _entry(b"1")
    out = extract_tarball(_write(tmp_path, _archive(members)), tmp_path / "out" / "head", tree)
    assert (out / "d" / "up").resolve() == out.resolve()
    assert (out / "d" / "over").read_bytes() == b"1"


def test_a_commit_date_that_the_disk_cannot_hold_does_not_matter(tmp_path: Path) -> None:
    def dated(name: str, kind: bytes, data: bytes = b"") -> Member:
        def add(tar: tarfile.TarFile) -> None:
            info = tarfile.TarInfo(name)
            info.type, info.size, info.mtime, info.mode = kind, len(data), 2**63 - 1, 0o755
            tar.addfile(info, io.BytesIO(data))

        return add

    members = [dated("r", tarfile.DIRTYPE), dated("r/a.txt", tarfile.REGTYPE, b"hello")]
    archive = _write(tmp_path, _archive(members))
    out = extract_tarball(archive, tmp_path / "out" / "head", {"a.txt": _entry(b"hello", "100755")})
    assert (out / "a.txt").read_bytes() == b"hello"


def test_a_failure_after_the_tree_was_put_in_place_takes_it_away_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(self: Path) -> None:
        raise OSError(errno.EIO, "SENTINEL", str(self))

    monkeypatch.setattr(Path, "rmdir", fail)
    out = tmp_path / "out" / "head"
    with pytest.raises(GitHubError, match="could not be extracted"):
        extract_tarball(_write(tmp_path, _archive(GOOD)), out, GOOD_TREE)
    assert list(out.parent.iterdir()) == []


def _linked(links: Mapping[str, str]) -> tuple[bytes, dict[str, TreeEntry]]:
    """An archive with the file ``f`` and ``links``, and the listing of the same commit."""
    members = [_special(f"r/{name}", tarfile.SYMTYPE, to) for name, to in links.items()]
    tree = {name: _entry(to.encode(), "120000") for name, to in links.items()}
    return _archive([_dir("r"), _file("r/f"), *members]), {"f": _entry(b"x"), **tree}


@pytest.mark.parametrize(
    "links",
    [{"a": "b", "b": "a"}, {"a": "a"}, {"a": "gone/x"}, {"l0": "f", "l1": "l0", "l2": "./l1"}],
    ids=["circle-of-two", "itself", "dangling", "short-chain"],
)
def test_links_that_the_data_filter_can_write_are_accepted(
    tmp_path: Path, links: dict[str, str]
) -> None:
    archive, tree = _linked(links)
    out = extract_tarball(_write(tmp_path, archive), tmp_path / "out" / "head", tree)
    assert {path.name for path in out.iterdir() if path.is_symlink()} == links.keys()


CHAIN = {"l0000": "f", **{f"l{i:04}": f"l{i - 1:04}" for i in range(1, 1200)}}
# more links than a kernel follows (macOS 32, Linux 40), fewer than the data filter does
LONG_WAY_TO_A_FILE = {**dict(list(CHAIN.items())[:60]), "z": "l0059/"}


@pytest.mark.parametrize(
    "links",
    [
        {"a": "b", "b": "a", "c": "a"},
        {"z": "f/x"},
        CHAIN,
        {"z": "f/"},
        {"z": "f/."},
        LONG_WAY_TO_A_FILE,
    ],
    ids=[
        "circle",
        "file-as-a-folder",
        "chain",
        "slash-on-a-file",
        "dot-on-a-file",
        "slash-on-a-file-far-away",
    ],
)
def test_links_that_extraction_cannot_keep_are_not_accepted(
    tmp_path: Path, links: dict[str, str]
) -> None:
    archive, tree = _linked(links)
    out = tmp_path / "out" / "head"
    with pytest.raises(GitHubError) as caught:
        extract_tarball(_write(tmp_path, archive), out, tree)
    assert type(caught.value) is GitHubError
    assert list(out.parent.iterdir()) == []


def test_a_disk_fault_does_not_hide_that_a_link_lost_its_slash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive, tree = _linked({"z": "f/"})
    _fails("os.stat", errno.EIO, name="z")(monkeypatch)
    with pytest.raises(GitHubError) as caught:
        extract_tarball(_write(tmp_path, archive), tmp_path / "out" / "head", tree)
    assert type(caught.value) is GitHubError
    assert list((tmp_path / "out").iterdir()) == []


def _deep(parts: int) -> tuple[bytes, dict[str, TreeEntry]]:
    """An archive whose one file has ``parts`` path parts, GitHub's top folder included."""
    path = "a/" * (parts - 2) + "f"
    return _archive([_dir("r"), _file("r/" + path, b"1")]), {path: _entry(b"1")}


def test_a_path_of_100_parts_is_accepted_and_one_of_101_is_refused(tmp_path: Path) -> None:
    archive, tree = _deep(100)
    out = extract_tarball(_write(tmp_path, archive), tmp_path / "out" / "head", tree)
    shutil.rmtree(out)
    archive, tree = _deep(101)
    with pytest.raises(GitHubError, match="too many directory levels"):
        extract_tarball(_write(tmp_path, archive), out, tree)
    assert list(out.parent.iterdir()) == []


_FEW_OPEN_FILES = """
import resource, sys
from pathlib import Path
from crossguard_api.github_port import GitHubError
from crossguard_api.tarball import extract_tarball
resource.setrlimit(resource.RLIMIT_NOFILE, (256, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
try:
    extract_tarball(Path(sys.argv[1]), Path(sys.argv[2]), {})
except GitHubError as error:
    print(type(error).__name__)
"""


@pytest.mark.parametrize("parts", [100, 255])
def test_a_deep_refused_tree_leaves_nothing_when_few_files_may_be_open(
    tmp_path: Path, parts: int
) -> None:
    # removing a tree holds one open file per level, and 256 is the usual limit on macOS
    archive, out = _write(tmp_path, _deep(parts)[0]), tmp_path / "out" / "head"
    run = subprocess.run(
        [sys.executable, "-c", _FEW_OPEN_FILES, str(archive), str(out)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.stdout.strip() == "GitHubError"
    assert "tree not used" in run.stderr and "not removed" not in run.stderr
    assert list(out.parent.iterdir()) == []


@pytest.mark.parametrize(
    ("archive", "message"),
    [(_archive(GOOD), "does not match its commit"), (b"not a gzip", "could not be extracted")],
)
def test_a_cleanup_that_fails_does_not_replace_the_error_that_ended_the_extraction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    archive: bytes,
    message: str,
) -> None:
    def fail(path: Path, **_kwargs: object) -> None:
        raise OSError(errno.EMFILE, "SENTINEL", str(path))

    monkeypatch.setattr(shutil, "rmtree", fail)
    source = _write(tmp_path, archive)
    with caplog.at_level(logging.DEBUG), pytest.raises(GitHubError, match=message):
        extract_tarball(source, tmp_path / "out" / "head", {})
    assert "error=OSError" in caplog.text
    for private in ("SENTINEL", "staging", str(tmp_path)):
        assert private not in caplog.text


def _extraction_fails_with(monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    def fail(*_args: object, **_kwargs: object) -> None:
        raise error

    monkeypatch.setattr(tarfile.TarFile, "extractall", fail)


@pytest.mark.parametrize(
    "error",
    [
        MemoryError(),
        RecursionError("SENTINEL"),
        EOFError("SENTINEL"),
        zlib.error("SENTINEL"),
        gzip.BadGzipFile("SENTINEL"),
        tarfile.ReadError("SENTINEL"),
        tarfile.AbsoluteLinkError(tarfile.TarInfo("SENTINEL")),
        # the last ones stand for what nobody thought of; a stop signal is one of them for this
        # code, and the worker's tests send a real one
        OSError("SENTINEL"),
        KeyError("SENTINEL"),
        type("Unknown", (Exception,), {})("SENTINEL"),
    ],
    ids=lambda e: type(e).__name__,
)
@pytest.mark.parametrize("step", ["archive", "extraction", "comparison"])
def test_no_error_blames_the_commit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    error: Exception,
    step: str,
) -> None:
    def fail(*_args: object, **_kwargs: object) -> None:
        raise error

    if step == "extraction":
        _extraction_fails_with(monkeypatch, error)
    elif step == "archive":
        monkeypatch.setattr(tarfile.TarFile, "extractfile", fail)
    else:
        monkeypatch.setattr(tarball, "_tree_on_disk", fail)
    with pytest.raises(GitHubError, match="could not be extracted") as caught:
        extract_tarball(_write(tmp_path, _archive(GOOD)), tmp_path / "out" / "head", GOOD_TREE)
    assert type(caught.value) is GitHubError
    assert "SENTINEL" not in str(caught.value) + caplog.text
    assert f"reason={type(error).__name__}" in caplog.text
    assert list((tmp_path / "out").iterdir()) == []


# ---- a disk that fails at one step of writing


def _add_script(tar: tarfile.TarFile) -> None:
    info = tarfile.TarInfo("org-repo-abc/run.sh")
    info.size, info.mode = 1, 0o755
    tar.addfile(info, io.BytesIO(b"1"))


Fault = Callable[[pytest.MonkeyPatch], None]
WRITTEN = [
    *GOOD,
    _add_script,
    _special("org-repo-abc/link", tarfile.SYMTYPE, "a.txt"),
    _special("org-repo-abc/sub-link", tarfile.SYMTYPE, "sub"),
    _special("org-repo-abc/round", tarfile.SYMTYPE, "about"),
    _special("org-repo-abc/about", tarfile.SYMTYPE, "round"),
    _dir("org-repo-abc/vendored"),
]
WRITTEN_TREE = {
    **GOOD_TREE,
    "run.sh": _entry(b"1", "100755"),
    "link": _entry(b"a.txt", "120000"),
    "sub-link": _entry(b"sub", "120000"),
    "round": _entry(b"about", "120000"),
    "about": _entry(b"round", "120000"),
    "vendored": TreeEntry("160000", None),
}


def _fails(function: str, code: int, *, name: str, once: bool = False) -> Fault:
    """``function`` raises ``code`` for the entry ``name`` of the tree, the first time or always."""

    def apply(patch: pytest.MonkeyPatch) -> None:
        module, attribute = function.split(".")
        target = {"os": os, "tarfile": tarfile}[module]
        real, failed = getattr(target, attribute), list[str]()

        def call(*args: object, **kwargs: object) -> object:
            if any(str(arg).endswith("/" + name) for arg in args) and not (once and failed):
                failed.append(name)
                raise OSError(code, "SENTINEL", name)
            return real(*args, **kwargs)

        patch.setattr(target, attribute, call)

    return apply


class _LosesTheLastByte(io.FileIO):
    def write(self, data: Buffer, /) -> int:
        view = memoryview(data)
        super().write(view[:-1])
        return len(view)


def _short_write(patch: pytest.MonkeyPatch) -> None:
    def opened(name: str, mode: str = "rb") -> io.FileIO:
        return _LosesTheLastByte(name, mode) if mode == "wb" else io.FileIO(name, mode)

    patch.setattr(tarfile, "bltn_open", opened)


def _does_nothing(function: str) -> Fault:
    def nothing(*_args: object, **_kwargs: object) -> None:
        return None

    return lambda patch: patch.setattr(os, function, nothing)


def _everything_is_0777(patch: pytest.MonkeyPatch) -> None:
    real = os.chmod

    def chmod(path: str, _mode: int, **_kwargs: object) -> None:
        real(path, 0o777)

    patch.setattr(os, "chmod", chmod)


DISK_FAULTS: dict[str, Fault] = {
    "file-EIO-once": _fails("tarfile.bltn_open", errno.EIO, name="a.txt", once=True),
    "file-ENOSPC": _fails("tarfile.bltn_open", errno.ENOSPC, name="a.txt"),
    "file-EISDIR": _fails("tarfile.bltn_open", errno.EISDIR, name="a.txt"),
    "short-write": _short_write,
    "chmod-EIO-once": _fails("os.chmod", errno.EIO, name="run.sh", once=True),
    "chmod-EPERM": _fails("os.chmod", errno.EPERM, name="run.sh"),
    "chmod-does-nothing": _does_nothing("chmod"),
    "chmod-everything-0777": _everything_is_0777,
    "link-EIO-once": _fails("os.symlink", errno.EIO, name="link", once=True),
    "link-ENOSPC": _fails("os.symlink", errno.ENOSPC, name="link"),
    "link-ENOTSUP": _fails("os.symlink", errno.ENOTSUP, name="link"),
    "link-to-a-folder-EPERM": _fails("os.symlink", errno.EPERM, name="sub-link"),
    "link-in-a-circle-EIO-once": _fails("os.symlink", errno.EIO, name="about", once=True),
    "link-in-a-circle-ENOSPC": _fails("os.symlink", errno.ENOSPC, name="round"),
    "link-does-nothing": _does_nothing("symlink"),
    "folder-EIO-once": _fails("os.mkdir", errno.EIO, name="sub", once=True),
    "folder-ENOSPC": _fails("os.mkdir", errno.ENOSPC, name="vendored"),
    "folder-EEXIST": _fails("os.mkdir", errno.EEXIST, name="vendored"),
    "read-back-EIO": _fails("os.readlink", errno.EIO, name="link"),
}


@pytest.mark.parametrize("fault", DISK_FAULTS.values(), ids=DISK_FAULTS)
def test_a_disk_fault_at_any_step_can_be_tried_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: Fault
) -> None:
    archive, out = _write(tmp_path, _archive(WRITTEN)), tmp_path / "out" / "head"
    with monkeypatch.context() as patch:
        fault(patch)
        with pytest.raises(GitHubError) as caught:
            extract_tarball(archive, out, WRITTEN_TREE)
    assert type(caught.value) is GitHubError
    assert "SENTINEL" not in str(caught.value)
    assert list(out.parent.iterdir()) == []
    assert extract_tarball(archive, out, WRITTEN_TREE) == out


REAL_DIFFERENCES: dict[str, dict[str, TreeEntry | None]] = {
    "file-missing": {"more.txt": _entry(b"1")},
    "file-extra": {"a.txt": None},
    "file-with-other-content": {"a.txt": _entry(b"other")},
    "executable-bit-lost": {"a.txt": _entry(b"hello", "100755")},
    "executable-bit-gained": {"run.sh": _entry(b"1")},
    "link-missing": {"more": _entry(b"a.txt", "120000")},
    "link-extra": {"link": None},
    "link-with-other-target": {"link": _entry(b"sub/b.txt", "120000")},
    "link-where-a-file-is-listed": {"link": _entry(b"a.txt")},
    "file-where-a-link-is-listed": {"a.txt": _entry(b"hello", "120000")},
    "submodule-missing": {"more": TreeEntry("160000", None)},
    "empty-folder-extra": {"vendored": None},
    "submodule-with-content": {"sub": TreeEntry("160000", None), "sub/b.txt": None},
    "file-where-a-submodule-is-listed": {"a.txt": TreeEntry("160000", None)},
    "same-name-in-other-case": {"a.txt": None, "A.txt": _entry(b"hello")},
}


@pytest.mark.parametrize("change", REAL_DIFFERENCES.values(), ids=REAL_DIFFERENCES)
def test_a_difference_in_the_archive_is_found_before_anything_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: Mapping[str, TreeEntry | None]
) -> None:
    _extraction_fails_with(monkeypatch, AssertionError("something was written"))
    merged = {**WRITTEN_TREE, **change}
    listed = {path: entry for path, entry in merged.items() if entry is not None}
    out = tmp_path / "out" / "head"
    with pytest.raises(GitHubError, match="does not match its commit") as caught:
        extract_tarball(_write(tmp_path, _archive(WRITTEN)), out, listed)
    assert type(caught.value) is GitHubError
    assert list(out.parent.iterdir()) == []


@pytest.mark.parametrize("path", ["a.txt", "run.sh", "link", "vendored", "sub/b.txt"])
def test_a_tree_on_disk_that_differs_from_the_listing_is_never_returned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    extract = tarfile.TarFile.extractall

    def spoiled(self: tarfile.TarFile, to: Path, **kwargs: Any) -> None:
        extract(self, to, **kwargs)
        there = to / "org-repo-abc" / path
        shutil.rmtree(there) if there.is_dir() else there.unlink()

    monkeypatch.setattr(tarfile.TarFile, "extractall", spoiled)
    out = tmp_path / "out" / "head"
    with pytest.raises(GitHubError, match="on disk") as caught:
        extract_tarball(_write(tmp_path, _archive(WRITTEN)), out, WRITTEN_TREE)
    assert type(caught.value) is GitHubError
    assert list(out.parent.iterdir()) == []


def test_a_symlink_inside_the_tree_is_allowed(tmp_path: Path) -> None:
    members = [
        _dir("org-repo-abc"),
        _file("org-repo-abc/real.txt", b"1"),
        _special("org-repo-abc/alias", tarfile.SYMTYPE, "real.txt"),
    ]
    tree = {"real.txt": _entry(b"1"), "alias": _entry(b"real.txt", "120000")}
    out = extract_tarball(_write(tmp_path, _archive(members)), tmp_path / "out" / "head", tree)
    assert (out / "alias").read_bytes() == b"1"


def test_more_members_than_the_limit_raise_without_a_partial_tree(tmp_path: Path) -> None:
    members = [_dir("org-repo-abc"), *(_file(f"org-repo-abc/f{i}", b"1") for i in range(5))]
    tree = {f"f{i}": _entry(b"1") for i in range(5)}
    archive = _write(tmp_path, _archive(members))
    out = tmp_path / "out" / "head"
    with pytest.raises(GitHubError, match="too many members"):
        extract_tarball(archive, out, tree, max_members=5)
    assert list(out.parent.iterdir()) == []
    assert extract_tarball(archive, out, tree, max_members=6) == out


def test_more_bytes_than_the_limit_raise_without_a_partial_tree(tmp_path: Path) -> None:
    members = [
        _dir("org-repo-abc"),
        _file("org-repo-abc/a", b"x" * 600),
        _file("org-repo-abc/b", b"x" * 600),
    ]
    archive = _write(tmp_path, _archive(members))
    out = tmp_path / "out" / "head"
    with pytest.raises(GitHubError, match="too many bytes"):
        extract_tarball(archive, out, {}, max_bytes=1000)
    assert list(out.parent.iterdir()) == []


@pytest.mark.parametrize(
    "members", [[_file("one/a"), _file("two/b")], [_file("a.txt")], []], ids=["two", "file", "none"]
)
def test_an_archive_without_exactly_one_top_folder_is_refused(
    tmp_path: Path, members: list[Member]
) -> None:
    archive = _write(tmp_path, _archive(members))
    out = tmp_path / "out" / "head"
    with pytest.raises(GitHubError, match="top-level"):
        extract_tarball(archive, out, {})
    assert list(out.parent.iterdir()) == []


def test_a_corrupt_archive_and_an_existing_dest_are_refused(tmp_path: Path) -> None:
    out = tmp_path / "out" / "head"
    whole = _archive(GOOD)
    for damaged in (b"not a gzip", whole[: len(whole) // 2]):
        with pytest.raises(GitHubError, match="could not be extracted") as caught:
            extract_tarball(_write(tmp_path, damaged), out, {})
        assert type(caught.value) is GitHubError
    assert list(out.parent.iterdir()) == []
    out.mkdir()
    with pytest.raises(GitHubError, match="already exists"):
        extract_tarball(_write(tmp_path, _archive(GOOD)), out, GOOD_TREE)


@pytest.mark.parametrize("damage", ["cut before a file", "cut inside a header", "other bytes"])
def test_a_damaged_download_can_be_tried_again(tmp_path: Path, damage: str) -> None:
    whole = gzip.decompress(_archive(GOOD))
    with tarfile.open(fileobj=io.BytesIO(whole)) as tar:
        last = tar.getmembers()[-1].offset
    damaged = {
        "cut before a file": whole[:last],
        "cut inside a header": whole[: last + 100],
        "other bytes": whole.replace(b"hello", b"hellp"),
    }[damage]
    out = tmp_path / "out" / "head"
    # a complete gzip stream, as when whatever writes the tar into it goes wrong
    with pytest.raises(GitHubError) as caught:
        extract_tarball(_write(tmp_path, gzip.compress(damaged)), out, GOOD_TREE)
    assert type(caught.value) is GitHubError
    assert list(out.parent.iterdir()) == []
    assert extract_tarball(_write(tmp_path, gzip.compress(whole)), out, GOOD_TREE) == out


def test_a_failure_after_extraction_started_removes_unwritable_directories(tmp_path: Path) -> None:
    locked = [
        _dir("org-repo-abc"),
        _dir("org-repo-abc/locked", mode=0o000),
        _file("org-repo-abc/locked/x"),
    ]
    # a second top-level entry makes the post-extraction check fail after files were written
    both = _archive([*locked, _file("other", b"1")])
    out = tmp_path / "out" / "head"
    with pytest.raises(GitHubError, match="top-level"):
        extract_tarball(_write(tmp_path, both), out, {})
    assert list(out.parent.iterdir()) == []


# ---------------------------------------------------------------- download_tree

HOP = "https://codeload.example.invalid/tar/xyz?sig=abc"


def _listing(items: list[Item]) -> Item:
    return {"sha": SHA, "tree": items, "truncated": False}


@pytest.fixture(scope="module")
def pem() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


class _Download:
    """GitHub as ``download_tree`` sees it: one commit, its listing and its archive.

    ``branches`` maps a branch name to its commit. The listing and the archive are served for a
    commit id only, so a request that still names a branch is answered 404.
    """

    def __init__(
        self,
        pem: bytes,
        archive: bytes,
        listing: object,
        *,
        location: str = HOP,
        commit: str = SHA,
        branches: Mapping[str, str] | None = None,
        blobs: Mapping[str, bytes] | None = None,
    ) -> None:
        self.requests: list[httpx.Request] = []
        self.token = "".join(["gh", "s_", secrets.token_hex(16)])
        self.location = location
        self.archive = archive
        self.listing = listing
        self.commit = commit
        self.branches = dict(branches or {})
        self.blobs = dict(blobs or {})
        http = build_http_client(
            "https://api.github.com", transport=httpx.MockTransport(self.handle)
        )
        self.client = GitHubAppClient(AppAuth(7, pem, http), http, app_id=7)

    def paths(self) -> list[str]:
        return [r.url.path for r in self.requests]

    def fetched(self) -> list[str]:
        """The ids of the blobs asked for, in order."""
        found = (path.partition("/git/blobs/") for path in self.paths())
        return [blob_id for _, marker, blob_id in found if marker]

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path.replace(f"/repos/{OTHER_REPO}/", f"/repos/{REPO}/")
        if request.url.host == "codeload.example.invalid":
            return httpx.Response(200, content=self.archive)
        if path == f"/repos/{REPO}/installation":
            return httpx.Response(200, json={"id": 55})
        if path == "/app/installations/55/access_tokens":
            expires = datetime.fromtimestamp(4_102_444_800, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            return httpx.Response(201, json={"token": self.token, "expires_at": expires})
        if path == f"/repos/{REPO}/git/trees/{self.commit}":
            # without the parameter GitHub lists the top level only
            assert request.url.params["recursive"] == "1"
            return httpx.Response(200, json=self.listing)
        if path == f"/repos/{REPO}/tarball/{self.commit}":
            return httpx.Response(302, headers={"Location": self.location})
        blob = path.removeprefix(f"/repos/{REPO}/git/blobs/")
        if blob in self.blobs:
            # any other media type answers JSON with the bytes in base64
            assert request.headers["Accept"] == "application/vnd.github.raw+json"
            return httpx.Response(200, content=self.blobs[blob])
        for branch, commit in self.branches.items():
            if path == f"/repos/{REPO}/git/ref/heads/{branch}":
                found = {"ref": f"refs/heads/{branch}", "object": {"type": "commit", "sha": commit}}
                return httpx.Response(200, json=found)
        return httpx.Response(404)


def test_download_follows_one_https_hop_without_the_authorization_header(
    pem: bytes, tmp_path: Path
) -> None:
    rig = _Download(pem, _archive(GOOD), _listing(GOOD_ITEMS))
    out = rig.client.download_tree(REPO, SHA, tmp_path / "work" / "head")
    assert (out / "a.txt").read_bytes() == b"hello"
    api, hop = rig.requests[-2], rig.requests[-1]
    assert api.url.path == f"/repos/{REPO}/tarball/{SHA}"
    assert api.headers["Authorization"] == f"Bearer {rig.token}"
    assert hop.url.host == "codeload.example.invalid"
    assert "Authorization" not in hop.headers
    assert [p.name for p in out.parent.iterdir()] == ["head"]


def test_an_http_location_is_refused_before_a_second_request(pem: bytes, tmp_path: Path) -> None:
    http = "http://codeload.example.invalid/tar/xyz"
    rig = _Download(pem, _archive(GOOD), _listing(GOOD_ITEMS), location=http)
    with pytest.raises(GitHubError, match="https"):
        rig.client.download_tree(REPO, SHA, tmp_path / "work" / "head")
    assert not any(r.url.host == "codeload.example.invalid" for r in rig.requests)
    assert not (tmp_path / "work" / "head").exists()


def test_a_bad_download_leaves_no_partial_tree_and_no_temporary_file(
    pem: bytes, tmp_path: Path
) -> None:
    bad = _archive([_dir("r"), _special("r/link", tarfile.SYMTYPE, "../../x")])
    rig = _Download(pem, bad, _listing([_blob("link", b"../../x", "120000")]))
    with pytest.raises(GitHubError, match="unsafe") as caught:
        rig.client.download_tree(REPO, SHA, tmp_path / "work" / "head")
    assert list((tmp_path / "work").iterdir()) == []
    assert "codeload" not in str(caught.value)
    assert "sig=" not in str(caught.value)


@pytest.mark.parametrize("ref", ["main", "release/1.0"])
def test_a_branch_is_resolved_once_and_both_requests_name_its_commit(
    pem: bytes, tmp_path: Path, ref: str
) -> None:
    rig = _Download(pem, _archive(GOOD), _listing(GOOD_ITEMS), branches={ref: SHA})
    rig.client.download_tree(REPO, ref, tmp_path / "work" / "default")
    assert [
        p for p in rig.paths() if p.startswith(f"/repos/{REPO}/") and "installation" not in p
    ] == [
        f"/repos/{REPO}/git/ref/heads/{ref}",
        f"/repos/{REPO}/git/trees/{SHA}",
        f"/repos/{REPO}/tarball/{SHA}",
    ]


def test_a_traversing_or_unknown_branch_is_refused(pem: bytes, tmp_path: Path) -> None:
    rig = _Download(pem, _archive(GOOD), _listing(GOOD_ITEMS), branches={"main": SHA})
    with pytest.raises(GitHubError, match="invalid file path"):
        rig.client.download_tree(REPO, "main/../x", tmp_path / "work" / "default")
    assert rig.requests == []
    with pytest.raises(GitHubError, match="404"):
        rig.client.download_tree(REPO, "gone", tmp_path / "work" / "default")
    assert not any("tarball" in p for p in rig.paths())


# ---------------------------------------------------------------- the tree against the commit


@dataclass(frozen=True)
class _Commit:
    sha: str
    archive: bytes
    items: list[Item]
    blobs: dict[str, bytes]
    """Content by id of every blob the commit lists."""


def _commit(repo: Path, attributes: str = "") -> _Commit:
    """A commit made by the real git: its ``git archive`` output and its ``git ls-tree``."""
    env = {
        "PATH": os.environ["PATH"],
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "author@example.invalid",
        "GIT_COMMITTER_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "author@example.invalid",
    }

    def git(*args: str) -> bytes:
        return subprocess.run(
            ["git", *args], cwd=repo, env=env, check=True, capture_output=True
        ).stdout

    (repo / "app").mkdir(parents=True)
    (repo / "app" / "unchanged.py").write_bytes(b"import helper  # SENTINEL\n")
    (repo / "version.txt").write_bytes(b"$Format:%H$\n")
    (repo / "run.sh").write_bytes(b"echo\n")
    (repo / "run.sh").chmod(0o755)
    (repo / "empty").write_bytes(b"")
    (repo / "win.bat").write_bytes(b"echo\n")
    (repo / "ident.txt").write_bytes(b"$Id$\n")
    (repo / "wide.txt").write_bytes("w\n".encode("utf-16-le"))
    (repo / "alias").symlink_to("./app/unchanged.py")
    (repo / "dir-alias").symlink_to("app")
    if attributes:
        (repo / ".gitattributes").write_text(attributes, encoding="utf-8")
    git("init", "-q")
    git("add", "-A")
    git("update-index", "--add", "--cacheinfo", f"160000,{'e' * 40},vendored")
    git("commit", "-q", "-m", "one")
    sha = git("rev-parse", "HEAD").decode().strip()
    items: list[Item] = []
    for record in git("ls-tree", "-r", "-t", "-z", sha).decode().split("\0")[:-1]:
        meta, path = record.split("\t", 1)
        mode, _, object_id = meta.split(" ")
        items.append(_item(path, mode, object_id))
    blobs = {
        str(item["sha"]): git("cat-file", "blob", str(item["sha"]))
        for item in items
        if item["type"] == "blob"
    }
    archive = git("archive", "--format=tar.gz", "--prefix=org-repo-abc/", sha)
    return _Commit(sha, archive, items, blobs)


def _refused(rig: _Download, tmp_path: Path, error: type[GitHubError] = GitHubError) -> str:
    """The error text of a download that must fail and leave nothing behind."""
    work = tmp_path / "work"
    with pytest.raises(error) as caught:
        rig.client.download_tree(REPO, rig.commit, work / "head")
    assert type(caught.value) is error
    assert not work.exists() or list(work.iterdir()) == []
    return str(caught.value)


def test_a_tree_that_matches_its_commit_is_accepted(pem: bytes, tmp_path: Path) -> None:
    made = _commit(tmp_path / "repo")
    rig = _Download(pem, made.archive, _listing(made.items), commit=made.sha)
    out = rig.client.download_tree(REPO, made.sha, tmp_path / "work" / "head")
    assert (out / "app" / "unchanged.py").read_bytes() == b"import helper  # SENTINEL\n"
    assert (out / "alias").read_bytes() == b"import helper  # SENTINEL\n"
    assert list((out / "vendored").iterdir()) == []


TWO_HIDDEN = "app export-ignore\nversion.txt export-ignore\n"
"""Attributes for ``_commit`` that hide two files with ``TWO_HIDDEN_BYTES`` together."""
TWO_HIDDEN_BYTES = 38


def _serve(pem: bytes, made: _Commit, **blobs: bytes) -> _Download:
    """GitHub for ``made``; ``blobs`` replaces what is answered for an id."""
    served = {**made.blobs, **{key.removeprefix("b"): data for key, data in blobs.items()}}
    return _Download(pem, made.archive, _listing(made.items), commit=made.sha, blobs=served)


def _holds_exactly(root: Path, made: _Commit) -> None:
    """``root`` has every entry of the commit with its own bytes, and nothing else."""
    listed = {str(item["path"]): item for item in made.items}
    on_disk = {str(path.relative_to(root)) for path in root.rglob("*")}
    assert on_disk == listed.keys()
    for name, item in listed.items():
        path = root / name
        if item["mode"] == "120000":
            assert path.resolve() == (path.parent / made.blobs[str(item["sha"])].decode()).resolve()
        elif item["type"] == "blob":
            assert path.read_bytes() == made.blobs[str(item["sha"])]
            assert bool(path.stat().st_mode & 0o100) == (item["mode"] == "100755")
        else:
            assert path.is_dir()


@pytest.mark.parametrize(
    ("attributes", "fetches"),
    [
        ("app/unchanged.py export-ignore", 1),  # git leaves the folder in the archive, empty
        ("app export-ignore", 1),
        ("run.sh export-ignore", 1),
        ("alias export-ignore", 1),
        ("vendored export-ignore", 0),
        (".gitattributes export-ignore", 1),
        ("version.txt export-subst", 1),
        ("ident.txt ident", 1),
        ("*.bat text eol=crlf", 1),
        ("wide.txt text working-tree-encoding=UTF-16LE", 1),
        ("* export-ignore", 9),
    ],
)
def test_a_file_the_commit_hides_or_rewrites_in_its_archive_is_fetched_by_its_id(
    pem: bytes, tmp_path: Path, attributes: str, fetches: int
) -> None:
    made = _commit(tmp_path / "repo", attributes + "\n")
    rig = _serve(pem, made)
    out = rig.client.download_tree(REPO, made.sha, tmp_path / "work" / "head")
    _holds_exactly(out, made)
    assert len(rig.fetched()) == fetches
    assert [path.name for path in (tmp_path / "work").iterdir()] == ["head"]


def test_the_trees_of_one_review_fetch_a_blob_once(pem: bytes, tmp_path: Path) -> None:
    made = _commit(tmp_path / "repo", "app export-ignore\n*.bat text eol=crlf\n")
    rig = _serve(pem, made)
    for name in ("head", "merge_base", "default"):
        out = rig.client.download_tree(REPO, made.sha, tmp_path / "work" / name)
        _holds_exactly(out, made)
    assert len(rig.fetched()) == 2


def test_a_kept_blob_is_not_used_for_another_repository(pem: bytes, tmp_path: Path) -> None:
    made = _commit(tmp_path / "repo", "app export-ignore\n")
    rig = _serve(pem, made)
    for repo in (REPO, OTHER_REPO, REPO):
        rig.client.download_tree(repo, made.sha, tmp_path / "work" / f"{len(rig.requests)}")
    asked = [path for path in rig.paths() if "/git/blobs/" in path]
    assert [path.split("/git/")[0] for path in asked] == [f"/repos/{REPO}", f"/repos/{OTHER_REPO}"]


@pytest.mark.parametrize(("limit", "value"), [("BLOBS_KEPT", 1), ("BLOB_BYTES_KEPT", 30)])
def test_only_the_last_blobs_are_kept(
    pem: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str, value: int
) -> None:
    monkeypatch.setattr(github_client, limit, value)
    made = _commit(tmp_path / "repo", TWO_HIDDEN)
    rig = _serve(pem, made)
    for name in ("head", "default"):
        _holds_exactly(rig.client.download_tree(REPO, made.sha, tmp_path / "work" / name), made)
    assert len(rig.fetched()) == 4


def test_a_kept_blob_counts_against_the_limit_of_the_next_tree(
    pem: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    made = _commit(tmp_path / "repo", TWO_HIDDEN)
    rig = _serve(pem, made)
    rig.client.download_tree(REPO, made.sha, tmp_path / "work" / "default")
    monkeypatch.setattr("crossguard_api.tarball.MAX_RESTORED_BYTES", TWO_HIDDEN_BYTES - 1)
    with pytest.raises(GitHubError, match="too many files to fetch"):
        rig.client.download_tree(REPO, made.sha, tmp_path / "work" / "head")


def test_a_blob_with_other_bytes_is_neither_used_nor_kept(pem: bytes, tmp_path: Path) -> None:
    made = _commit(tmp_path / "repo", "app export-ignore\n")
    blob_id = next(str(i["sha"]) for i in made.items if i["path"] == "app/unchanged.py")
    rig = _serve(pem, made, **{"b" + blob_id: b"import other  # SENTINEL\n"})
    with pytest.raises(GitHubError) as caught:
        rig.client.download_tree(REPO, made.sha, tmp_path / "work" / "head")
    assert not isinstance(caught.value, ReviewRefusedError)  # GitHub's answer, not the commit
    for private in ("unchanged", "SENTINEL", blob_id, rig.token):
        assert private not in str(caught.value)
    rig.blobs = dict(made.blobs)
    _holds_exactly(rig.client.download_tree(REPO, made.sha, tmp_path / "work" / "head"), made)


def test_a_blob_that_cannot_be_fetched_is_tried_again_later(pem: bytes, tmp_path: Path) -> None:
    made = _commit(tmp_path / "repo", "app export-ignore\n")
    rig = _Download(pem, made.archive, _listing(made.items), commit=made.sha)
    with pytest.raises(GitHubError) as caught:
        rig.client.download_tree(REPO, made.sha, tmp_path / "work" / "head")
    assert not isinstance(caught.value, ReviewRefusedError)
    assert list((tmp_path / "work").iterdir()) == []


@pytest.mark.parametrize(
    ("limit", "value"), [("MAX_RESTORED", 1), ("MAX_RESTORED_BYTES", TWO_HIDDEN_BYTES - 1)]
)
def test_more_than_the_limit_to_fetch_leaves_no_tree(
    pem: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str, value: int
) -> None:
    made = _commit(tmp_path / "repo", TWO_HIDDEN)
    rig = _serve(pem, made)
    with monkeypatch.context() as patch:
        patch.setattr(f"crossguard_api.tarball.{limit}", value)
        with pytest.raises(GitHubError, match="too many files to fetch") as caught:
            rig.client.download_tree(REPO, made.sha, tmp_path / "work" / "head")
    assert type(caught.value) is GitHubError
    assert list((tmp_path / "work").iterdir()) == []
    if limit == "MAX_RESTORED":
        assert rig.fetched() == []
    # positive control: exactly the limit is fetched
    monkeypatch.setattr(f"crossguard_api.tarball.{limit}", value + 1)
    _holds_exactly(rig.client.download_tree(REPO, made.sha, tmp_path / "work" / "head"), made)


def test_nothing_is_fetched_for_a_tree_that_is_refused_anyway(pem: bytes, tmp_path: Path) -> None:
    archive = _archive([_dir("top"), _file("top/extra.txt")])
    rig = _Download(pem, archive, _listing([_blob("a.txt", b"a")]))
    _refused(rig, tmp_path)
    assert rig.fetched() == []


def test_both_limits_are_for_archived_and_fetched_files_together(tmp_path: Path) -> None:
    archive = _write(tmp_path, _archive([_dir("top"), _file("top/a.txt", b"hello")]))
    tree = {"a.txt": _entry(b"hello"), "b.txt": _entry(b"world")}

    def fetch(_blob_id: str, _limit: int) -> bytes:
        return b"world"

    out = tmp_path / "out" / "head"
    with pytest.raises(GitHubError, match="too many bytes"):
        extract_tarball(archive, out, tree, fetch, max_bytes=9)
    with pytest.raises(GitHubError, match="too many members"):
        extract_tarball(archive, out, tree, fetch, max_members=2)
    assert extract_tarball(archive, out, tree, fetch, max_members=3, max_bytes=10) == out
    assert (out / "b.txt").exists()


def _bytes_by_id(*contents: bytes) -> dict[str, bytes]:
    return {str(_entry(data).blob_id): data for data in contents}


@pytest.mark.parametrize("fault", DISK_FAULTS.values(), ids=DISK_FAULTS)
def test_a_disk_fault_while_fetched_entries_are_written_can_be_tried_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: Fault
) -> None:
    # nothing but the top folder is archived: every entry of the tree is fetched
    archive, out = _write(tmp_path, _archive([_dir("org-repo-abc")])), tmp_path / "out" / "head"
    blobs = _bytes_by_id(b"hello", b"world", b"1", b"a.txt", b"sub", b"about", b"round")

    def fetch(blob_id: str, _limit: int) -> bytes:
        return blobs[blob_id]

    with monkeypatch.context() as patch:
        fault(patch)
        with pytest.raises(GitHubError) as caught:
            extract_tarball(archive, out, WRITTEN_TREE, fetch)
    assert type(caught.value) is GitHubError
    assert list(out.parent.iterdir()) == []
    assert extract_tarball(archive, out, WRITTEN_TREE, fetch) == out


def test_a_damaged_file_is_fetched_again_and_the_tree_is_whole(tmp_path: Path) -> None:
    stored = gzip.compress(gzip.decompress(_archive(GOOD)), compresslevel=0)
    source = _write(tmp_path, stored.replace(b"hello", b"hellp"))
    blobs = _bytes_by_id(b"hello")
    out = extract_tarball(source, tmp_path / "out" / "head", GOOD_TREE, lambda i, _limit: blobs[i])
    assert (out / "a.txt").read_bytes() == b"hello"


@pytest.mark.parametrize("target", [b"/etc/hosts", b"../../outside", b"", b"a\x00b"])
def test_a_fetched_link_passes_the_same_checks_as_an_archived_one(
    pem: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: bytes
) -> None:
    item = _blob("link", target, "120000")
    archive = _archive([_dir("top"), _file("top/a.txt", b"a")])
    listing = _listing([_blob("a.txt", b"a"), item])
    rig = _Download(pem, archive, listing, blobs={str(item["sha"]): target})
    _extraction_fails_with(monkeypatch, AssertionError("something was written"))
    assert "could not be extracted" not in _refused(rig, tmp_path)
    assert rig.fetched() == [item["sha"]]


def test_a_fetched_file_is_not_written_through_a_link(pem: bytes, tmp_path: Path) -> None:
    # the listing names a path below something that is a link in the archive
    archive = _archive(
        [_dir("top"), _file("top/real/a", b"a"), _special("top/d", tarfile.SYMTYPE, "real")]
    )
    listed = [_blob("real/a", b"a"), _blob("d", b"real", "120000"), _blob("d/a", b"other")]
    blobs = {
        str(item["sha"]): data for item, data in zip(listed, (b"a", b"real", b"other"), strict=True)
    }
    rig = _Download(pem, archive, _listing(listed), blobs=blobs)
    assert "a file and a directory of one name" in _refused(rig, tmp_path)


@pytest.mark.parametrize("good", [True, False])
def test_a_download_that_cannot_be_removed_changes_no_result(
    pem: bytes,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    good: bool,
) -> None:
    unlink = Path.unlink

    def fail(self: Path, missing_ok: bool = False) -> None:
        if "-download-" in self.name:
            raise PermissionError(errno.EPERM, "SENTINEL", str(self))
        unlink(self, missing_ok)

    monkeypatch.setattr(Path, "unlink", fail)
    rig = _Download(pem, _archive(GOOD), _listing(GOOD_ITEMS if good else GOOD_ITEMS[:1]))
    out = tmp_path / "work" / "head"
    if good:
        assert rig.client.download_tree(REPO, SHA, out) == out
    else:
        with pytest.raises(GitHubError, match="does not match"):
            rig.client.download_tree(REPO, SHA, out)
    assert "download not removed error=PermissionError" in caplog.text
    assert "SENTINEL" not in caplog.text and str(tmp_path) not in caplog.text


def test_a_branch_without_a_commit_id_is_not_followed(pem: bytes, tmp_path: Path) -> None:
    rig = _Download(pem, _archive(GOOD), _listing(GOOD_ITEMS), branches={"main": "not-an-id"})
    with pytest.raises(GitHubError, match="malformed"):
        rig.client.download_tree(REPO, "main", tmp_path / "work" / "head")
    assert not any("git/trees" in path for path in rig.paths())


def test_a_truncated_listing_is_refused_before_the_download(pem: bytes, tmp_path: Path) -> None:
    rig = _Download(pem, _archive(GOOD), {**_listing(GOOD_ITEMS), "truncated": True})
    assert "truncated" in _refused(rig, tmp_path, ReviewRefusedError)
    assert not any("tarball" in p for p in rig.paths())


def test_a_download_over_the_byte_limit_is_refused(
    pem: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(github_client, "MAX_BYTES", 10)
    rig = _Download(pem, _archive(GOOD), _listing(GOOD_ITEMS))
    assert "too large" in _refused(rig, tmp_path)


@pytest.mark.parametrize(
    "listing",
    [
        [],
        {"truncated": False},
        {"tree": GOOD_ITEMS},
        {"tree": GOOD_ITEMS, "truncated": "false"},
        {"tree": GOOD_ITEMS, "truncated": 0},
        _listing([_item("a.txt", "100644", "not-an-id")]),
        _listing([{"path": "a.txt"}]),
        _listing([{"mode": "100644", "sha": "d" * 40}]),
        _listing([_item("a.txt", "", "d" * 40)]),
        _listing([_item("a.txt", "blob", "d" * 40)]),
    ],
    ids=[
        "not-an-object",
        "no-tree",
        "no-truncated",
        "truncated-text",
        "truncated-number",
        "bad-id",
        "no-mode",
        "no-path",
        "empty-mode",
        "mode-that-is-no-number",
    ],
)
def test_a_malformed_listing_is_refused(pem: bytes, tmp_path: Path, listing: object) -> None:
    rig = _Download(pem, _archive(GOOD), listing)
    message = _refused(rig, tmp_path)
    assert "malformed" in message
    assert "a.txt" not in message


@pytest.mark.parametrize(
    "item", [_item("b.txt", "100600", "d" * 40), _blob("a.txt", b"hello")], ids=["mode", "twice"]
)
def test_a_commit_with_an_entry_that_cannot_be_compared_is_refused(
    pem: bytes, tmp_path: Path, item: Item
) -> None:
    rig = _Download(pem, _archive(GOOD), _listing([*GOOD_ITEMS, item]))
    message = _refused(rig, tmp_path)
    assert "cannot be compared" in message
    assert "a.txt" not in message and "b.txt" not in message
    assert not any("tarball" in path for path in rig.paths())


@pytest.mark.parametrize(
    ("extra", "items"),
    [
        ([_file("r/more", b"1")], []),
        ([_dir("r/more")], []),
        ([_file("r/run", b"1")], [_blob("run", b"1", "100755")]),
        ([_file("r/link", b"a.txt")], [_blob("link", b"a.txt", "120000")]),
        ([_special("r/link", tarfile.SYMTYPE, "a.txt")], [_blob("link", b"b.txt", "120000")]),
        ([_special("r/link", tarfile.SYMTYPE, "a.txt")], [_blob("link", b"a.txt")]),
        ([_dir("r/dep"), _file("r/dep/x", b"1")], [_item("dep", "160000", "e" * 40)]),
        ([_file("r/dep", b"1")], [_item("dep", "160000", "e" * 40)]),
    ],
    ids=[
        "extra-file",
        "extra-directory",
        "lost-executable-bit",
        "symlink-as-file",
        "symlink-retargeted",
        "file-as-symlink",
        "submodule-with-content",
        "submodule-as-file",
    ],
)
def test_any_other_difference_is_refused(
    pem: bytes, tmp_path: Path, extra: list[Member], items: list[Item]
) -> None:
    base = [_dir("r"), _file("r/a.txt", b"hello")]
    listing = _listing([_blob("a.txt", b"hello"), *items])
    rig = _Download(pem, _archive([*base, *extra]), listing)
    assert "does not match" in _refused(rig, tmp_path)
    assert rig.fetched() == []


@pytest.mark.parametrize("target", ["d/", "d/.", "./d", "d//x", ".", "./", "gone/"])
def test_a_symlink_that_leads_where_the_commit_says_is_accepted(
    pem: bytes, tmp_path: Path, target: str
) -> None:
    members = [_dir("r"), _dir("r/d"), _file("r/d/x", b"1")]
    link = _special("r/link", tarfile.SYMTYPE, target)
    items = [_blob("d/x", b"1"), _blob("link", target.encode(), "120000")]
    rig = _Download(pem, _archive([*members, link]), _listing(items))
    out = rig.client.download_tree(REPO, SHA, tmp_path / "work" / "head")
    assert (out / "link").is_symlink()


def test_a_symlink_target_that_extraction_would_repoint_is_refused(
    pem: bytes, tmp_path: Path
) -> None:
    # the standard library writes "d/../a.txt" as "a.txt"; with "d" a symlink these are two files
    members = [
        _dir("r"),
        _file("r/a.txt", b"benign"),
        _dir("r/tests"),
        _dir("r/tests/deep"),
        _file("r/tests/a.txt", b"other"),
        _file("r/tests/deep/x", b"1"),
        _special("r/d", tarfile.SYMTYPE, "tests/deep"),
        _special("r/link", tarfile.SYMTYPE, "d/../a.txt"),
    ]
    items = [
        _blob("a.txt", b"benign"),
        _blob("tests/a.txt", b"other"),
        _blob("tests/deep/x", b"1"),
        _blob("d", b"tests/deep", "120000"),
        _blob("link", b"d/../a.txt", "120000"),
    ]
    rig = _Download(pem, _archive(members), _listing(items))
    assert "extraction would change" in _refused(rig, tmp_path)
