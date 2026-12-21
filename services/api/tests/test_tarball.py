"""Tarball extraction limits and the download redirect hop. Archives are built at runtime."""

from __future__ import annotations

import io
import secrets
import tarfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from crossguard_api.github_auth import AppAuth
from crossguard_api.github_client import GitHubAppClient, build_http_client
from crossguard_api.github_port import GitHubError
from crossguard_api.tarball import extract_tarball

REPO = "example-org/acme-ledger"
SHA = "a" * 40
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
    with pytest.raises(GitHubError):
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
    with pytest.raises(GitHubError, match="too many members"):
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
    with pytest.raises(GitHubError, match="too many bytes"):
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
    with pytest.raises(GitHubError, match="could not be extracted"):
        extract_tarball(_write(tmp_path, b"not a gzip"), out)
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


class _Download:
    def __init__(self, pem: bytes, location: str, archive: bytes) -> None:
        self.requests: list[httpx.Request] = []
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
        if path.startswith(f"/repos/{REPO}/tarball/"):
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
    assert rig.requests[-2].url.path == f"/repos/{REPO}/tarball/{ref}"
    before = len(rig.requests)
    with pytest.raises(GitHubError):
        rig.client.download_tree(REPO, f"{ref}/../x", tmp_path / "work" / "other")
    assert len(rig.requests) == before
