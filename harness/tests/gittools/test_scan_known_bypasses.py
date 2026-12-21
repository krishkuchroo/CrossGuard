"""Known bypasses of the push scan, kept as strict expected-fail tests.

Each test asserts what would hold if the gap were closed: the push is refused. Today each
push goes through, so each test fails as expected; the day one starts passing the suite
fails and the entry is removed from the list of known bypasses.
"""

from __future__ import annotations

import gzip
from pathlib import Path

import pytest

from crossguard_contracts import ArgLabel, McpMount
from crossguard_harness.git_ops import GitleaksScanner
from crossguard_harness.upstream import UpstreamUnavailable
from crossguard_harness.upstream_launcher import check_mount

from .conftest import Repos, RigFactory
from .test_push_fetch import PUSH, deny_on_label, fake_aws_key


def _push_is_refused(
    files: dict[str, bytes], gitleaks_path: str, make_rig: RigFactory, repos: Repos, tmp: Path
) -> bool:
    for name, data in files.items():
        (repos.work / name).write_bytes(data)
        repos.git(repos.work, "add", name)
    repos.git(repos.work, "commit", "-q", "-m", "add files")
    scanner = GitleaksScanner(gitleaks_path, cwd=str(tmp))
    rig = make_rig(rules=[deny_on_label(ArgLabel.DIFF_FAILS_SECRET_SCAN)], scanner=scanner)
    outcome = rig.tools.call("git_push", PUSH)
    return outcome.is_error is True and repos.remote_ref("refs/heads/feature/x") is None


def _line(key: str) -> str:
    return f"aws_access_key_id = {key}\n"


def test_control_a_plain_text_secret_is_refused(
    gitleaks_path: str, make_rig: RigFactory, repos: Repos, real_tmp: Path
) -> None:
    files = {"a.txt": _line(fake_aws_key()).encode()}
    assert _push_is_refused(files, gitleaks_path, make_rig, repos, real_tmp)


@pytest.mark.xfail(
    strict=True, raises=AssertionError, reason="known bypass: the scan reads the patch as UTF-8"
)
@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-be", "utf-32"])
def test_a_secret_in_a_wide_encoding_is_refused(
    encoding: str, gitleaks_path: str, make_rig: RigFactory, repos: Repos, real_tmp: Path
) -> None:
    files = {"a.txt": _line(fake_aws_key()).encode(encoding)}
    assert _push_is_refused(files, gitleaks_path, make_rig, repos, real_tmp)


@pytest.mark.xfail(
    strict=True, raises=AssertionError, reason="known bypass: a secret split in two is not matched"
)
def test_a_secret_split_across_two_literals_is_refused(
    gitleaks_path: str, make_rig: RigFactory, repos: Repos, real_tmp: Path
) -> None:
    key = fake_aws_key()
    text = f'a = "{key[:10]}"\nb = "{key[10:]}"\nkey = a + b\n'
    assert _push_is_refused({"a.py": text.encode()}, gitleaks_path, make_rig, repos, real_tmp)


@pytest.mark.xfail(
    strict=True, raises=AssertionError, reason="known bypass: compressed files are not unpacked"
)
def test_a_secret_inside_a_gzip_file_is_refused(
    gitleaks_path: str, make_rig: RigFactory, repos: Repos, real_tmp: Path
) -> None:
    files = {"a.gz": gzip.compress(_line(fake_aws_key()).encode())}
    assert _push_is_refused(files, gitleaks_path, make_rig, repos, real_tmp)


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known bypass: a zero-width character inside the secret hides it",
)
def test_a_secret_with_a_zero_width_character_is_refused(
    gitleaks_path: str, make_rig: RigFactory, repos: Repos, real_tmp: Path
) -> None:
    key = fake_aws_key()
    files = {"a.txt": _line(key[:4] + "\u200b" + key[4:]).encode()}
    assert _push_is_refused(files, gitleaks_path, make_rig, repos, real_tmp)


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known bypass: the author name is not part of the scanned text",
)
def test_a_secret_as_the_commit_author_name_is_refused(
    gitleaks_path: str, make_rig: RigFactory, repos: Repos, real_tmp: Path
) -> None:
    key = fake_aws_key()
    (repos.work / "a.txt").write_text("harmless\n", encoding="utf-8")
    repos.git(repos.work, "add", "a.txt")
    repos.git(repos.work, "commit", "-q", "-m", "add", f"--author={key} <a@example.invalid>")
    scanner = GitleaksScanner(gitleaks_path, cwd=str(real_tmp))
    rig = make_rig(rules=[deny_on_label(ArgLabel.DIFF_FAILS_SECRET_SCAN)], scanner=scanner)
    outcome = rig.tools.call("git_push", PUSH)
    assert outcome.is_error is True
    assert repos.remote_ref("refs/heads/feature/x") is None


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known bypass: a mount source that contains a system directory is accepted",
)
@pytest.mark.parametrize("source", ["/var", "/usr"])
def test_a_mount_source_containing_a_system_directory_is_refused(source: str) -> None:
    refused = False
    try:
        check_mount(McpMount(source=source, target="/m"), forbidden_roots=())
    except UpstreamUnavailable:
        refused = True
    assert refused
