"""Tarball extraction limits, the download redirect hop and the check of the downloaded tree.

Archives are built at runtime, some of them by the real ``git archive``.
"""

from __future__ import annotations

import hashlib
import io
import os
import secrets
import subprocess
import tarfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from crossguard_api.github_auth import AppAuth
from crossguard_api.github_client import GitHubAppClient, build_http_client
from crossguard_api.github_port import GitHubError, TreeRefusedError
from crossguard_api.tarball import TreeEntry, extract_tarball

REPO = "example-org/acme-ledger"
SHA = "a" * 40
TREE = "b" * 40
Member = Callable[[tarfile.TarFile], None]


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


def test_a_single_top_level_directory_becomes_dest(tmp_path: Path) -> None:
    out = tmp_path / "out" / "head"
    result = extract_tarball(_write(tmp_path, _archive(GOOD)), out)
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
        _special("org-repo-abc/hard", tarfile.LNKTYPE, "../outside"),
        _special("org-repo-abc/dev", tarfile.CHRTYPE),
        _special("org-repo-abc/blk", tarfile.BLKTYPE),
        _special("org-repo-abc/pipe", tarfile.FIFOTYPE),
    ],
    ids=[
        "inner-dotdot",
        "leading-dotdot",
        "absolute",
        "backslash",
        "symlink-outside",
        "symlink-absolute",
        "hardlink-outside",
        "char-device",
        "block-device",
        "fifo",
    ],
)
def test_unsafe_members_are_refused_and_leave_nothing(tmp_path: Path, bad: Member) -> None:
    archive = _write(
        tmp_path, _archive([_dir("org-repo-abc"), _file("org-repo-abc/ok", b"1"), bad])
    )
    out = tmp_path / "out" / "head"
    with pytest.raises(TreeRefusedError):
        extract_tarball(archive, out)
    assert not out.exists()
    assert list(out.parent.iterdir()) == []


def test_a_symlink_inside_the_tree_is_allowed(tmp_path: Path) -> None:
    members = [
        _dir("org-repo-abc"),
        _file("org-repo-abc/real.txt", b"1"),
        _special("org-repo-abc/alias", tarfile.SYMTYPE, "real.txt"),
    ]
    out = extract_tarball(_write(tmp_path, _archive(members)), tmp_path / "out" / "head")
    assert (out / "alias").read_bytes() == b"1"


def test_more_members_than_the_limit_raise_without_a_partial_tree(tmp_path: Path) -> None:
    members = [_dir("org-repo-abc"), *(_file(f"org-repo-abc/f{i}", b"1") for i in range(5))]
    archive = _write(tmp_path, _archive(members))
    out = tmp_path / "out" / "head"
    with pytest.raises(TreeRefusedError, match="too many members"):
        extract_tarball(archive, out, max_members=5)
    assert list(out.parent.iterdir()) == []
    assert extract_tarball(archive, out, max_members=6) == out


def test_more_bytes_than_the_limit_raise_without_a_partial_tree(tmp_path: Path) -> None:
    members = [
        _dir("org-repo-abc"),
        _file("org-repo-abc/a", b"x" * 600),
        _file("org-repo-abc/b", b"x" * 600),
    ]
    archive = _write(tmp_path, _archive(members))
    out = tmp_path / "out" / "head"
    with pytest.raises(TreeRefusedError, match="too many bytes"):
        extract_tarball(archive, out, max_bytes=1000)
    assert list(out.parent.iterdir()) == []


def test_two_top_level_entries_are_refused(tmp_path: Path) -> None:
    archive = _write(tmp_path, _archive([_file("one/a"), _file("two/b")]))
    out = tmp_path / "out" / "head"
    with pytest.raises(GitHubError, match="top-level"):
        extract_tarball(archive, out)
    assert list(out.parent.iterdir()) == []


def test_a_corrupt_archive_and_an_existing_dest_are_refused(tmp_path: Path) -> None:
    out = tmp_path / "out" / "head"
    with pytest.raises(GitHubError, match="could not be extracted") as caught:
        extract_tarball(_write(tmp_path, b"not a gzip"), out)
    assert type(caught.value) is GitHubError  # a bad download, not the commit's fault: retried
    assert list(out.parent.iterdir()) == []
    out.mkdir()
    with pytest.raises(GitHubError, match="already exists"):
        extract_tarball(_write(tmp_path, _archive(GOOD)), out)


def test_a_failure_after_extraction_started_removes_unwritable_directories(tmp_path: Path) -> None:
    locked = [
        _dir("org-repo-abc"),
        _dir("org-repo-abc/locked", mode=0o000),
        _file("org-repo-abc/locked/x"),
    ]
    # a second top-level entry makes the post-extraction check fail after files were written
    both = _archive([*locked, _file("other", b"1")])
    out = tmp_path / "out" / "head"
    with pytest.raises(GitHubError):
        extract_tarball(_write(tmp_path, both), out)
    assert list(out.parent.iterdir()) == []


# ---------------------------------------------------------------- download_tree


@pytest.fixture(scope="module")
def pem() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


Json = dict[str, Any]


def _blob_id(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def _entry(path: str, data: bytes, mode: str = "100644", kind: str = "blob") -> Json:
    return {"path": path, "mode": mode, "type": kind, "sha": _blob_id(data)}


def _listing(archive: bytes) -> list[Json]:
    """What GitHub would list for a commit whose archive is complete."""
    entries: list[Json] = []
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for member in tar:
            _, _, path = member.name.partition("/")
            if member.isreg():
                content = tar.extractfile(member)
                assert content is not None
                mode = "100755" if member.mode & 0o100 else "100644"
                entries.append(_entry(path, content.read(), mode))
            elif member.issym():
                entries.append(_entry(path, member.linkname.encode(), "120000"))
            elif path:
                entries.append({"path": path, "mode": "040000", "type": "tree", "sha": "c" * 40})
    return entries


class _Download:
    """GitHub's answers for one commit: its archive and, by default, a listing that matches it."""

    def __init__(
        self, pem: bytes, location: str, archive: bytes, listing: list[Json] | None = None
    ) -> None:
        self.requests: list[httpx.Request] = []
        self.commit: Json = {"sha": SHA, "tree": {"sha": TREE}}
        self.tree: Json = {
            "sha": TREE,
            "tree": _listing(archive) if listing is None else listing,
            "truncated": False,
        }
        self.ref_object: Json = {"type": "commit", "sha": SHA}
        self.token = "".join(["gh", "s_", secrets.token_hex(16)])
        self.location = location
        self.archive = archive
        http = build_http_client(
            "https://api.github.com", transport=httpx.MockTransport(self.handle)
        )
        self.client = GitHubAppClient(AppAuth(7, pem, http), http, app_id=7)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path == f"/repos/{REPO}/installation":
            return httpx.Response(200, json={"id": 55})
        if path == "/app/installations/55/access_tokens":
            expires = datetime.fromtimestamp(4_102_444_800, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            return httpx.Response(201, json={"token": self.token, "expires_at": expires})
        if path == f"/repos/{REPO}/git/commits/{SHA}":
            return httpx.Response(200, json=self.commit)
        if path == f"/repos/{REPO}/git/trees/{TREE}":
            return httpx.Response(200, json=self.tree)
        if path.startswith(f"/repos/{REPO}/git/ref/heads/"):
            name = path.removeprefix(f"/repos/{REPO}/git/ref/")
            return httpx.Response(200, json={"ref": f"refs/{name}", "object": self.ref_object})
        if path == f"/repos/{REPO}/tarball/{SHA}":
            return httpx.Response(302, headers={"Location": self.location})
        if request.url.host == "codeload.example.invalid":
            return httpx.Response(200, content=self.archive)
        return httpx.Response(404)


def test_download_follows_one_https_hop_without_the_authorization_header(
    pem: bytes, tmp_path: Path
) -> None:
    rig = _Download(pem, "https://codeload.example.invalid/tar/xyz?sig=abc", _archive(GOOD))
    out = rig.client.download_tree(REPO, SHA, tmp_path / "work" / "head")
    assert (out / "a.txt").read_bytes() == b"hello"
    api, hop = rig.requests[-2], rig.requests[-1]
    assert api.url.path == f"/repos/{REPO}/tarball/{SHA}"
    assert api.headers["Authorization"] == f"Bearer {rig.token}"
    assert hop.url.host == "codeload.example.invalid"
    assert "Authorization" not in hop.headers
    assert [p.name for p in out.parent.iterdir()] == ["head"]


def test_an_http_location_is_refused_before_a_second_request(pem: bytes, tmp_path: Path) -> None:
    rig = _Download(pem, "http://codeload.example.invalid/tar/xyz", _archive(GOOD))
    with pytest.raises(GitHubError, match="https"):
        rig.client.download_tree(REPO, SHA, tmp_path / "work" / "head")
    assert not any(r.url.host == "codeload.example.invalid" for r in rig.requests)
    assert not (tmp_path / "work" / "head").exists()


def test_a_bad_download_leaves_no_partial_tree_and_no_temporary_file(
    pem: bytes, tmp_path: Path
) -> None:
    bad = _archive([_dir("r"), _special("r/link", tarfile.SYMTYPE, "../../x")])
    rig = _Download(pem, "https://codeload.example.invalid/tar/xyz", bad)
    with pytest.raises(GitHubError) as caught:
        rig.client.download_tree(REPO, SHA, tmp_path / "work" / "head")
    assert list((tmp_path / "work").iterdir()) == []
    assert "codeload" not in str(caught.value)
    assert "sig=" not in str(caught.value)


@pytest.mark.parametrize("ref", ["main", "release/1.0"])
def test_download_accepts_a_branch_name_and_refuses_a_traversing_one(
    pem: bytes, tmp_path: Path, ref: str
) -> None:
    rig = _Download(pem, "https://codeload.example.invalid/tar/xyz", _archive(GOOD))
    rig.client.download_tree(REPO, ref, tmp_path / "work" / "default")
    asked = [r.url.path for r in rig.requests if r.url.path.startswith(f"/repos/{REPO}/")]
    # the branch is looked up once; everything after that names the commit it pointed at
    assert asked[-4:] == [
        f"/repos/{REPO}/git/ref/heads/{ref}",
        f"/repos/{REPO}/git/commits/{SHA}",
        f"/repos/{REPO}/git/trees/{TREE}",
        f"/repos/{REPO}/tarball/{SHA}",
    ]
    before = len(rig.requests)
    with pytest.raises(GitHubError):
        rig.client.download_tree(REPO, f"{ref}/../x", tmp_path / "work" / "other")
    assert len(rig.requests) == before


# ---------------------------------------------------------------- the tree is the commit's tree

HOP = "https://codeload.example.invalid/tar/xyz"


def _refused(rig: _Download, tmp_path: Path) -> str:
    """The error text of a download that must fail as a mismatch and leave nothing."""
    work = tmp_path / "work"
    with pytest.raises(TreeRefusedError) as caught:
        rig.client.download_tree(REPO, SHA, work / "head")
    assert list(work.iterdir()) == []
    return str(caught.value)


def _git(cwd: Path, *args: str) -> bytes:
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(cwd),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    done = subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True)
    return done.stdout


def _committed(tmp_path: Path, attributes: str) -> tuple[bytes, list[Json]]:
    """A commit's ``git archive`` and its listing from git's own database."""
    repo = tmp_path / "repo"
    (repo / "app" / "deep er").mkdir(parents=True)
    (repo / "app" / "main.py").write_bytes(b"import helper\n")
    (repo / "app" / "version.py").write_bytes(b'v = "$Format:%H$"\n')
    (repo / "app" / "deep er" / "caf\u00e9.bin").write_bytes(b"\xff\x00\r\n")
    (repo / "empty").write_bytes(b"")
    (repo / "run.sh").write_bytes(b"#!/bin/sh\n")
    (repo / "run.sh").chmod(0o755)
    (repo / "run.bat").write_bytes(b"echo\n")
    (repo / "file-link").symlink_to("./app/main.py")
    (repo / "dir-link").symlink_to("app/")
    (repo / ".gitattributes").write_text(attributes)
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{'d' * 40},vendored")
    _git(repo, "commit", "-q", "-m", "one")
    archive = _git(repo, "archive", "--format=tar.gz", "--prefix=org-repo-abc/", "HEAD")
    listing: list[Json] = []
    for line in _git(repo, "ls-tree", "-r", "-t", "-z", "HEAD").split(b"\0")[:-1]:
        meta, _, path = line.partition(b"\t")
        mode, kind, sha = meta.decode().split(" ")
        listing.append({"path": path.decode(), "mode": mode, "type": kind, "sha": sha})
    return archive, listing


def test_a_real_archive_of_an_ordinary_commit_is_accepted(pem: bytes, tmp_path: Path) -> None:
    archive, listing = _committed(tmp_path, "* text=auto\n*.sh text eol=lf\n")
    assert {e["type"] for e in listing} == {"blob", "tree", "commit"}
    rig = _Download(pem, HOP, archive, listing)
    out = rig.client.download_tree(REPO, SHA, tmp_path / "work" / "head")
    assert (out / "file-link").read_bytes() == b"import helper\n"
    assert os.access(out / "run.sh", os.X_OK)


@pytest.mark.parametrize(
    "attributes",
    [
        "app/main.py export-ignore",
        "app export-ignore",
        ".gitattributes export-ignore",
        "file-link export-ignore",
        "app/version.py export-subst",
    ],
)
def test_a_real_archive_changed_by_the_commits_own_attributes_is_refused(
    pem: bytes, tmp_path: Path, attributes: str
) -> None:
    archive, listing = _committed(tmp_path, attributes + "\n")
    message = _refused(_Download(pem, HOP, archive, listing), tmp_path)
    assert not any(e["path"] in message for e in listing)


@pytest.mark.xfail(
    strict=True,
    raises=TreeRefusedError,
    reason="known gap: a repository that uses eol=crlf, export-ignore or similar attributes for "
    "good reasons cannot be reviewed, because its archive never equals its commit",
)
def test_a_repository_with_crlf_batch_files_can_be_reviewed(pem: bytes, tmp_path: Path) -> None:
    archive, listing = _committed(tmp_path, "*.bat text eol=crlf\n")
    _Download(pem, HOP, archive, listing).client.download_tree(REPO, SHA, tmp_path / "w" / "head")


TREE_MEMBERS = [
    _dir("r"),
    _file("r/a.txt", b"hello"),
    _dir("r/sub"),
    _file("r/sub/b.txt", b"world"),
    _special("r/alias", tarfile.SYMTYPE, "a.txt"),
]
TREE_LISTING = [
    _entry("a.txt", b"hello"),
    _entry("sub/b.txt", b"world"),
    _entry("alias", b"a.txt", "120000"),
]


@pytest.mark.parametrize(
    "listing",
    [
        [*TREE_LISTING, _entry("sub/hidden.py", b"x")],
        TREE_LISTING[1:],
        [_entry("a.txt", b"HELLO"), *TREE_LISTING[1:]],
        [_entry("a.txt", b"hello", "100755"), *TREE_LISTING[1:]],
        [_entry("a.txt", b"hello", "120000"), *TREE_LISTING[1:]],
        [_entry("A.txt", b"hello"), *TREE_LISTING[1:]],
        [*TREE_LISTING[:2], _entry("alias", b"sub/b.txt", "120000")],
        [*TREE_LISTING[:2], _entry("alias", b"a.txt")],
        [*TREE_LISTING[:2], _entry("alias", b"hello")],
        [TREE_LISTING[0], TREE_LISTING[2], _entry("sub", b"", "160000", "commit")],
        [],
    ],
    ids=[
        "missing-file",
        "unlisted-file",
        "other-content",
        "lost-executable-bit",
        "file-for-a-link",
        "other-case",
        "other-link-target",
        "link-for-a-file",
        "link-for-its-target",
        "file-inside-a-submodule",
        "empty-listing",
    ],
)
def test_any_difference_from_the_listing_is_refused(
    pem: bytes, tmp_path: Path, listing: list[Json]
) -> None:
    rig = _Download(pem, HOP, _archive(TREE_MEMBERS), listing)
    message = _refused(rig, tmp_path)
    assert "a.txt" not in message
    assert "hidden" not in message


def test_the_same_tree_is_accepted(pem: bytes, tmp_path: Path) -> None:
    rig = _Download(pem, HOP, _archive(TREE_MEMBERS), TREE_LISTING)
    assert rig.client.download_tree(REPO, SHA, tmp_path / "work" / "head").is_dir()


def test_ids_of_a_sha256_repository_are_compared_too(tmp_path: Path) -> None:
    archive = _write(tmp_path, _archive([_dir("r"), _file("r/a", b"hello")]))
    good = {"a": TreeEntry("100644", hashlib.sha256(b"blob 5\0hello").hexdigest())}
    assert extract_tarball(archive, tmp_path / "good", expected=good).is_dir()
    bad = {"a": TreeEntry("100644", hashlib.sha256(b"blob 5\0HELLO").hexdigest())}
    with pytest.raises(TreeRefusedError):
        extract_tarball(archive, tmp_path / "bad", expected=bad)


def test_a_member_written_through_a_link_is_refused(pem: bytes, tmp_path: Path) -> None:
    members = [
        _dir("r"),
        _dir("r/real"),
        _special("r/link", tarfile.SYMTYPE, "real"),
        _file("r/link/x.py", b"1"),
    ]
    listing = [_entry("link/x.py", b"1"), _entry("link", b"real", "120000")]
    _refused(_Download(pem, HOP, _archive(members), listing), tmp_path)


@pytest.mark.parametrize(
    ("part", "change"),
    [
        ("tree", {"truncated": True}),
        ("tree", {"truncated": None}),
        ("tree", {"sha": "e" * 40}),
        ("tree", {"tree": [_entry("a", b"1"), _entry("a", b"2")]}),
        ("tree", {"tree": [_entry("a", b"1", kind="tag")]}),
        ("tree", {"tree": None}),
        ("tree", {"tree": [{"path": "a", "type": "blob"}]}),
        ("commit", {"sha": "e" * 40}),
        ("commit", {"tree": {"sha": "main"}}),
    ],
    ids=[
        "truncated",
        "truncated-unknown",
        "another-tree",
        "a-path-twice",
        "unknown-type",
        "no-entries",
        "entry-without-an-id",
        "another-commit",
        "bad-tree-id",
    ],
)
def test_a_listing_that_cannot_be_trusted_stops_before_the_download(
    pem: bytes, tmp_path: Path, part: str, change: Json
) -> None:
    rig = _Download(pem, HOP, _archive(GOOD))
    getattr(rig, part).update(change)
    with pytest.raises(GitHubError) as caught:
        rig.client.download_tree(REPO, SHA, tmp_path / "work" / "head")
    # only a listing GitHub says is truncated is a fact about the commit
    truncated = change.get("truncated") is True
    assert type(caught.value) is (TreeRefusedError if truncated else GitHubError)
    assert not any("/tarball/" in r.url.path for r in rig.requests)
    assert not (tmp_path / "work" / "head").exists()


def test_a_branch_that_does_not_name_a_commit_is_refused(pem: bytes, tmp_path: Path) -> None:
    rig = _Download(pem, HOP, _archive(GOOD))
    rig.ref_object = {"type": "tag", "sha": SHA}
    with pytest.raises(GitHubError, match="malformed"):
        rig.client.download_tree(REPO, "main", tmp_path / "work" / "head")
