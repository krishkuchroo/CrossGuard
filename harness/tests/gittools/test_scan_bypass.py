"""Ways a review found to carry a secret past the push scan; each is now refused."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from crossguard_contracts import ArgLabel, McpMount
from crossguard_harness.git_ops import SCAN_FINDINGS, ArgumentError, GitleaksScanner, check_ref_name
from crossguard_harness.upstream import UpstreamUnavailable
from crossguard_harness.upstream_launcher import check_mount

from .conftest import Repos, RigFactory
from .test_push_fetch import PUSH, deny_on_label, fake_aws_key


def _commit(repos: Repos, message: str, files: dict[str, bytes]) -> None:
    for name, data in files.items():
        target = repos.work / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        repos.git(repos.work, "add", name)
    repos.git(repos.work, "commit", "-q", "-m", message)


def _line(key: str) -> bytes:
    return f"aws_access_key_id = {key}\n".encode()


@pytest.mark.parametrize(
    "case", ["nul-byte", "no-diff-attribute", "binary-attribute", "allow-comment", "message"]
)
def test_a_secret_cannot_ride_past_the_scan(
    case: str, gitleaks_path: str, make_rig: RigFactory, repos: Repos, real_tmp: Path
) -> None:
    key = fake_aws_key()
    if case == "nul-byte":
        _commit(repos, "add blob", {"a.bin": b"\x00\n" + _line(key)})
    elif case == "no-diff-attribute":
        _commit(repos, "add", {".gitattributes": b"*.txt -diff\n", "a.txt": _line(key)})
    elif case == "binary-attribute":
        _commit(repos, "add", {".gitattributes": b"*.txt binary\n", "a.txt": _line(key)})
    elif case == "allow-comment":
        _commit(repos, "add", {"a.txt": _line(key).rstrip(b"\n") + b" # gitleaks:allow\n"})
    else:
        _commit(repos, f"note aws_access_key_id = {key}", {"a.txt": b"harmless\n"})
    scanner = GitleaksScanner(gitleaks_path, cwd=str(real_tmp))
    rig = make_rig(rules=[deny_on_label(ArgLabel.DIFF_FAILS_SECRET_SCAN)], scanner=scanner)

    outcome = rig.tools.call("git_push", PUSH)

    assert outcome.is_error is True
    assert repos.remote_ref("refs/heads/feature/x") is None
    assert rig.audit_events()[-1]["body"]["scanner"] == SCAN_FINDINGS
    assert key not in outcome.text


@pytest.mark.parametrize("name", ["main\n", "main\r", "feature/x\n"])
def test_a_ref_name_with_a_trailing_line_break_is_refused(name: str) -> None:
    with pytest.raises(ArgumentError):
        check_ref_name(name, field="branch")


def test_a_socket_or_system_directory_is_not_mounted() -> None:
    import shutil
    import socket
    import tempfile

    short = tempfile.mkdtemp(dir="/tmp", prefix="cg")
    path = os.path.join(os.path.realpath(short), "s.sock")
    listener = socket.socket(socket.AF_UNIX)
    try:
        listener.bind(path)
        with pytest.raises(UpstreamUnavailable):
            check_mount(McpMount(source=path, target="/s"), forbidden_roots=())
    finally:
        listener.close()
        shutil.rmtree(short, ignore_errors=True)
    with pytest.raises(UpstreamUnavailable):
        check_mount(McpMount(source="/etc", target="/e"), forbidden_roots=())
