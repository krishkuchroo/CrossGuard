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
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import crossguard_api.github_client as github_client
from crossguard_api.github_auth import AppAuth
from crossguard_api.github_client import GitHubAppClient, build_http_client
from crossguard_api.github_port import GitHubError, TreeRefusedError
from crossguard_api.tarball import TreeEntry, extract_tarball

REPO = "example-org/acme-ledger"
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
    ],
)
def test_unsafe_members_are_refused_and_leave_nothing(tmp_path: Path, bad: Member) -> None:
    archive = _write(
        tmp_path, _archive([_dir("org-repo-abc"), _file("org-repo-abc/ok", b"1"), bad])
    )
    out = tmp_path / "out" / "head"
    with pytest.raises(TreeRefusedError, match="unsafe"):
        extract_tarball(archive, out, {})
    assert not out.exists()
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
    with pytest.raises(TreeRefusedError, match="link target"):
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


@pytest.mark.parametrize("found", [b"hellp", b"hel\0o"])
def test_a_download_with_a_wrong_checksum_is_not_the_commits_fault(
    tmp_path: Path, found: bytes
) -> None:
    raw = gzip.decompress(_archive(GOOD))
    # level 0 stores the bytes as they are, so exactly one file can be damaged
    stored = gzip.compress(raw, compresslevel=0)
    assert stored.count(b"hello") == 1
    out = tmp_path / "out" / "head"
    with pytest.raises(GitHubError, match="could not be extracted") as caught:
        extract_tarball(_write(tmp_path, stored.replace(b"hello", found)), out, GOOD_TREE)
    assert type(caught.value) is GitHubError
    assert list(out.parent.iterdir()) == []
    # the control: the same bytes with their own checksum are what GitHub meant to send
    other = gzip.compress(raw.replace(b"hello", found), compresslevel=0)
    with pytest.raises(TreeRefusedError, match="1 different"):
        extract_tarball(_write(tmp_path, other), out, GOOD_TREE)


def test_the_checksum_of_an_endless_archive_is_not_waited_for(tmp_path: Path) -> None:
    archive = _archive([_dir("r"), _file("r/a", bytes(4 * 1024 * 1024))])
    wrong = archive[:-8] + bytes(4) + archive[-4:]
    out = tmp_path / "out" / "head"
    with pytest.raises(TreeRefusedError, match="too many bytes"):
        extract_tarball(_write(tmp_path, wrong), out, {}, max_bytes=1000)
    # the control: the checksum is wrong, which reading to the end finds
    with pytest.raises(GitHubError) as caught:
        extract_tarball(_write(tmp_path, wrong), out, {}, max_bytes=3 * 1024 * 1024)
    assert type(caught.value) is GitHubError


def _chmod_fails(code: int) -> Callable[..., None]:
    def chmod(path: str, _mode: int, **_kwargs: object) -> None:
        raise OSError(code, "SENTINEL", path)

    return chmod


def _chmod_fails_once() -> Callable[..., None]:
    chmod, failed = os.chmod, list[str]()

    def once(path: str, mode: int, **_kwargs: object) -> None:
        if not failed:
            failed.append(path)
            raise OSError(errno.EIO, "SENTINEL", path)
        chmod(path, mode)

    return once


def _chmod_does_nothing(_path: str, _mode: int, **_kwargs: object) -> None:
    return None


def _chmod_always_0777(path: str, _mode: int, *, chmod: Callable[..., None] = os.chmod) -> None:
    chmod(path, 0o777)


@pytest.mark.parametrize(
    "chmod",
    [
        *(_chmod_fails(code) for code in (errno.EIO, errno.EPERM, errno.ENOSPC, errno.EROFS)),
        _chmod_fails_once(),
        _chmod_does_nothing,
        _chmod_always_0777,
    ],
    ids=["EIO", "EPERM", "ENOSPC", "EROFS", "EIO-once", "keeps-no-modes", "everything-0777"],
)
def test_a_disk_that_loses_the_executable_bit_is_not_the_commits_fault(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, chmod: Callable[..., None]
) -> None:
    def script(tar: tarfile.TarFile) -> None:
        info = tarfile.TarInfo("org-repo-abc/run.sh")
        info.size, info.mode = 1, 0o755
        tar.addfile(info, io.BytesIO(b"1"))

    archive = _write(tmp_path, _archive([*GOOD, script]))
    tree = {**GOOD_TREE, "run.sh": _entry(b"1", "100755")}
    out = tmp_path / "out" / "head"
    with monkeypatch.context() as patch:
        patch.setattr(os, "chmod", chmod)
        with pytest.raises(GitHubError, match="could not be extracted") as caught:
            extract_tarball(archive, out, tree)
    assert type(caught.value) is GitHubError
    assert list(out.parent.iterdir()) == []
    assert extract_tarball(archive, out, tree) == out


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


@pytest.mark.parametrize(
    "bad",
    [
        [_file("r/" + "n" * 300)],
        [_file("r/" + "/".join(["d" * 200] * 30) + "/f")],
        [_special("r/a", tarfile.SYMTYPE, "n" * 5000)],
        [
            _special("r/a", tarfile.SYMTYPE, "b"),
            _special("r/b", tarfile.SYMTYPE, "a"),
            _special("r/c", tarfile.SYMTYPE, "a"),
        ],
        [_file("r/f"), _special("r/z", tarfile.SYMTYPE, "f/x")],
        [_file("r/" + "a/" * 300 + "f")],
    ],
    ids=["long-name", "long-path", "long-target", "link-loop", "link-through-file", "deep"],
)
def test_names_and_links_the_disk_cannot_hold_are_refused_for_good(
    tmp_path: Path, bad: list[Member]
) -> None:
    out = tmp_path / "out" / "head"
    with pytest.raises(TreeRefusedError, match="unsafe"):
        extract_tarball(_write(tmp_path, _archive([_dir("r"), *bad])), out, {})
    assert list(out.parent.iterdir()) == []


def _deep(parts: int) -> tuple[bytes, dict[str, TreeEntry]]:
    """An archive whose one file has ``parts`` path parts, GitHub's top folder included."""
    path = "a/" * (parts - 2) + "f"
    return _archive([_dir("r"), _file("r/" + path, b"1")]), {path: _entry(b"1")}


def test_a_path_of_100_parts_is_accepted_and_one_of_101_is_refused(tmp_path: Path) -> None:
    archive, tree = _deep(100)
    out = extract_tarball(_write(tmp_path, archive), tmp_path / "out" / "head", tree)
    shutil.rmtree(out)
    archive, tree = _deep(101)
    with pytest.raises(TreeRefusedError, match="too many directory levels"):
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
    assert (run.stdout.strip(), run.stderr) == ("TreeRefusedError", "")
    assert list(out.parent.iterdir()) == []


@pytest.mark.parametrize(
    ("archive", "error"), [(_archive(GOOD), TreeRefusedError), (b"not a gzip", GitHubError)]
)
def test_a_cleanup_that_fails_does_not_replace_the_error_that_ended_the_extraction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    archive: bytes,
    error: type[GitHubError],
) -> None:
    def fail(path: Path, **_kwargs: object) -> None:
        raise OSError(errno.EMFILE, "SENTINEL", str(path))

    monkeypatch.setattr(shutil, "rmtree", fail)
    source = _write(tmp_path, archive)
    with caplog.at_level(logging.DEBUG), pytest.raises(GitHubError) as caught:
        extract_tarball(source, tmp_path / "out" / "head", {})
    assert type(caught.value) is error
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
        *(OSError(code, "SENTINEL") for code in (errno.ENOSPC, errno.EDQUOT, errno.EIO)),
        *(OSError(code, "SENTINEL") for code in (errno.ENOMEM, errno.EMFILE, errno.ENFILE)),
        MemoryError(),
        EOFError("SENTINEL"),
        zlib.error("SENTINEL"),
        gzip.BadGzipFile("SENTINEL"),
        tarfile.ReadError("SENTINEL"),
        # the last ones stand for what nobody thought of; a stop signal is one of them for this
        # code, and the worker's tests send a real one
        OSError(errno.ENOENT, "SENTINEL"),  # the directory was removed underneath
        OSError(errno.EPERM, "SENTINEL"),
        OSError("SENTINEL"),
        KeyError("SENTINEL"),
        type("Unknown", (Exception,), {})("SENTINEL"),
    ],
    ids=lambda e: f"{type(e).__name__}-{getattr(e, 'errno', None)}",
)
def test_an_error_that_is_not_known_to_be_the_commits_can_be_tried_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    _extraction_fails_with(monkeypatch, error)
    with pytest.raises(GitHubError, match="could not be extracted") as caught:
        extract_tarball(_write(tmp_path, _archive(GOOD)), tmp_path / "out" / "head", GOOD_TREE)
    assert type(caught.value) is GitHubError
    assert "SENTINEL" not in str(caught.value)
    assert list((tmp_path / "out").iterdir()) == []


@pytest.mark.parametrize(
    "error",
    [
        *(OSError(code, "SENTINEL") for code in (errno.ENAMETOOLONG, errno.EILSEQ, errno.ELOOP)),
        *(OSError(code, "SENTINEL") for code in (errno.EEXIST, errno.ENOTDIR, errno.EISDIR)),
        RecursionError("SENTINEL"),
        tarfile.AbsoluteLinkError(tarfile.TarInfo("SENTINEL")),
    ],
    ids=lambda e: f"{type(e).__name__}-{getattr(e, 'errno', None)}",
)
def test_the_errors_that_only_a_commit_can_cause_refuse_the_tree_for_good(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    _extraction_fails_with(monkeypatch, error)
    with pytest.raises(TreeRefusedError, match="unsafe") as caught:
        extract_tarball(_write(tmp_path, _archive(GOOD)), tmp_path / "out" / "head", GOOD_TREE)
    assert "SENTINEL" not in str(caught.value)


def test_the_list_of_error_codes_that_blame_the_commit_is_exactly_this_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive, blamed = _write(tmp_path, _archive(GOOD)), set[str]()
    for code, name in errno.errorcode.items():
        _extraction_fails_with(monkeypatch, OSError(code, "SENTINEL"))
        with pytest.raises(GitHubError) as caught:
            extract_tarball(archive, tmp_path / "out" / "head", GOOD_TREE)
        if isinstance(caught.value, TreeRefusedError):
            blamed.add(name)
    assert blamed == {"ENAMETOOLONG", "EILSEQ", "ELOOP", "EEXIST", "ENOTDIR", "EISDIR"}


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
    with pytest.raises(TreeRefusedError, match="too many members"):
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
    with pytest.raises(TreeRefusedError, match="too many bytes"):
        extract_tarball(archive, out, {}, max_bytes=1000)
    assert list(out.parent.iterdir()) == []


def test_two_top_level_entries_are_refused(tmp_path: Path) -> None:
    archive = _write(tmp_path, _archive([_file("one/a"), _file("two/b")]))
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
        # the download went wrong, not the commit: another try can succeed
        assert not isinstance(caught.value, TreeRefusedError)
    assert list(out.parent.iterdir()) == []
    out.mkdir()
    with pytest.raises(GitHubError, match="already exists"):
        extract_tarball(_write(tmp_path, _archive(GOOD)), out, GOOD_TREE)


@pytest.mark.parametrize("cut", ["before a file", "inside a header", "before the end marker"])
def test_an_archive_that_was_cut_short_is_not_the_commits_fault(tmp_path: Path, cut: str) -> None:
    whole = gzip.decompress(_archive(GOOD))
    with tarfile.open(fileobj=io.BytesIO(whole)) as tar:
        last = tar.getmembers()[-1]
    end = {
        "before a file": last.offset,
        "inside a header": last.offset + 100,
        "before the end marker": len(whole.rstrip(b"\0")) // 512 * 512 + 512,
    }[cut]
    out = tmp_path / "out" / "head"
    # a complete gzip stream, as when whatever writes the tar into it dies
    with pytest.raises(GitHubError, match="could not be extracted") as caught:
        extract_tarball(_write(tmp_path, gzip.compress(whole[:end])), out, GOOD_TREE)
    assert not isinstance(caught.value, TreeRefusedError)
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
    ) -> None:
        self.requests: list[httpx.Request] = []
        self.token = "".join(["gh", "s_", secrets.token_hex(16)])
        self.location = location
        self.archive = archive
        self.listing = listing
        self.commit = commit
        self.branches = dict(branches or {})
        http = build_http_client(
            "https://api.github.com", transport=httpx.MockTransport(self.handle)
        )
        self.client = GitHubAppClient(AppAuth(7, pem, http), http, app_id=7)

    def paths(self) -> list[str]:
        return [r.url.path for r in self.requests]

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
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
    archive = git("archive", "--format=tar.gz", "--prefix=org-repo-abc/", sha)
    return _Commit(sha, archive, items)


def _refused(rig: _Download, tmp_path: Path, error: type[GitHubError] = GitHubError) -> str:
    """The error text of a download that must fail and leave nothing behind."""
    work = tmp_path / "work"
    with pytest.raises(error) as caught:
        rig.client.download_tree(REPO, rig.commit, work / "head")
    assert not work.exists() or list(work.iterdir()) == []
    return str(caught.value)


def test_a_tree_that_matches_its_commit_is_accepted(pem: bytes, tmp_path: Path) -> None:
    made = _commit(tmp_path / "repo")
    rig = _Download(pem, made.archive, _listing(made.items), commit=made.sha)
    out = rig.client.download_tree(REPO, made.sha, tmp_path / "work" / "head")
    assert (out / "app" / "unchanged.py").read_bytes() == b"import helper  # SENTINEL\n"
    assert (out / "alias").read_bytes() == b"import helper  # SENTINEL\n"
    assert list((out / "vendored").iterdir()) == []


@pytest.mark.parametrize(
    "attributes",
    [
        "app/unchanged.py export-ignore",
        "app export-ignore",
        "alias export-ignore",
        "vendored export-ignore",
        "version.txt export-subst",
        "*.py text eol=crlf",
    ],
)
def test_a_file_the_commit_hides_or_rewrites_in_its_archive_is_refused(
    pem: bytes, tmp_path: Path, attributes: str
) -> None:
    made = _commit(tmp_path / "repo", attributes + "\n")
    rig = _Download(pem, made.archive, _listing(made.items), commit=made.sha)
    message = _refused(rig, tmp_path, TreeRefusedError)
    assert "does not match" in message
    for private in ("unchanged", "app", "alias", "vendored", "version", "SENTINEL", made.sha):
        assert private not in message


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
        with pytest.raises(TreeRefusedError, match="does not match"):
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
    assert "truncated" in _refused(rig, tmp_path, TreeRefusedError)
    assert not any("tarball" in p for p in rig.paths())


def test_a_download_over_the_byte_limit_is_refused(
    pem: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(github_client, "MAX_BYTES", 10)
    rig = _Download(pem, _archive(GOOD), _listing(GOOD_ITEMS))
    assert "too large" in _refused(rig, tmp_path, TreeRefusedError)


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
    message = _refused(rig, tmp_path, TreeRefusedError)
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
        ([_special("r/link", tarfile.SYMTYPE, "")], [_blob("link", b"", "120000")]),
        ([_special("r/link", tarfile.SYMTYPE, "a.txt/")], [_blob("link", b"a.txt/", "120000")]),
        ([_special("r/link", tarfile.SYMTYPE, "a.txt/.")], [_blob("link", b"a.txt/.", "120000")]),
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
        "symlink-to-nothing",
        "symlink-slash-on-a-file",
        "symlink-dot-on-a-file",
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
    assert "does not match" in _refused(rig, tmp_path, TreeRefusedError)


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
    assert "does not match" in _refused(rig, tmp_path, TreeRefusedError)


@pytest.mark.xfail(
    strict=True,
    raises=TreeRefusedError,
    reason="known gap: a repository that uses eol=crlf, export-ignore, export-subst, ident or "
    "working-tree-encoding for good reasons is refused on every pull request",
)
def test_a_repository_with_a_harmless_line_ending_rule_can_be_reviewed(
    pem: bytes, tmp_path: Path
) -> None:
    made = _commit(tmp_path / "repo", "*.bat text eol=crlf\n")
    rig = _Download(pem, made.archive, _listing(made.items), commit=made.sha)
    out = rig.client.download_tree(REPO, made.sha, tmp_path / "work" / "head")
    assert (out / "win.bat").read_bytes() == b"echo\n"
