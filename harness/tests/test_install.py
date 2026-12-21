"""Session directory and install record rules."""

from __future__ import annotations

import os
import re
import stat

import pytest

from crossguard_harness.base import HarnessError
from crossguard_harness.install import (
    InstallRecord,
    create_session_dir,
    install_record_path,
    read_install_record,
    session_dir_id,
    workspace_id,
    write_install_record,
)
from crossguard_harness.probes import Expectation, ProbeOutcome, ProbeResult


def test_ids_are_hex_of_the_documented_length() -> None:
    assert re.fullmatch(r"[0-9a-f]{16}", workspace_id("/some/workspace"))
    assert re.fullmatch(r"[0-9a-f]{12}", session_dir_id("token"))


def test_create_session_dir_is_private_and_names_its_files(harness_home: str) -> None:
    session = create_session_dir(harness_home, "token-1")
    assert stat.S_IMODE(os.stat(session.path).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(os.path.dirname(session.path)).st_mode) == 0o700
    assert session.socket_path == os.path.join(session.path, "pdp.sock")
    assert os.path.basename(session.settings_path) == "settings.json"
    assert os.path.basename(session.probe_settings_path) == "settings.probe.json"
    assert os.path.basename(session.mcp_config_path) == "mcp.json"


def test_create_session_dir_refuses_a_socket_path_over_100_bytes() -> None:
    long_home = "/tmp/" + "h" * 90
    with pytest.raises(HarnessError, match=r"pdp\.sock path would be \d+ bytes") as caught:
        create_session_dir(long_home, "token-2")
    assert caught.value.remedy is not None
    assert not os.path.exists(long_home)


@pytest.mark.parametrize("name", ["", ".", "..", "a/b", "../x", "-x", "x" * 65, "a b"])
def test_install_record_path_refuses_bad_profile_names(harness_home: str, name: str) -> None:
    with pytest.raises(HarnessError):
        install_record_path(harness_home, "/ws", name)


def test_install_record_path_layout(harness_home: str) -> None:
    path = install_record_path(harness_home, "/ws", "default")
    assert path == os.path.join(harness_home, "installs", workspace_id("/ws"), "default.json")


def _record(workspace: str) -> InstallRecord:
    return InstallRecord(
        record_version=1,
        workspace_root=workspace,
        workspace_id=workspace_id(workspace),
        profile_name="default",
        manifest_ref="refs/remotes/origin/HEAD",
        manifest_commit="a" * 40,
        manifest_digest="b" * 64,
        toolchain_dirs=(),
        platform="darwin",
        sandbox_digest="c" * 64,
        expansion_digest="d" * 64,
        claude_path="/usr/local/bin/claude",
        claude_version="2.1.353",
        created_at="2026-12-20T00:00:00Z",
        probes=(
            ProbeResult(
                probe_id="control.python",
                rule_ids=(),
                expected=Expectation.ALLOWED,
                outcome=ProbeOutcome.PASS,
                observed_status=0,
                detail="observed allowed",
            ),
        ),
    )


def test_install_record_round_trips_with_mode_0600(harness_home: str) -> None:
    record = _record("/ws")
    path = write_install_record(harness_home, record)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode) == 0o700
    assert read_install_record(harness_home, "/ws", "default") == record


def test_reading_a_missing_record_returns_none(harness_home: str) -> None:
    assert read_install_record(harness_home, "/ws", "default") is None


def test_a_corrupt_record_names_the_command_to_run(harness_home: str) -> None:
    path = write_install_record(harness_home, _record("/ws"))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("{not json")
    with pytest.raises(HarnessError) as caught:
        read_install_record(harness_home, "/ws", "default")
    assert caught.value.remedy is not None
    assert "crossguard harness init" in caught.value.remedy
