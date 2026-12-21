"""proxy.json: written private, read like pdp.json, refused when it is not this session's."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from crossguard_harness.proxy_config import (
    CONFIG_MAX_BYTES,
    PROXY_CONFIG_NAME,
    ProxyConfig,
    ProxyConfigError,
    read_proxy_config,
    write_proxy_config,
)


def _fields(session_dir: str) -> dict[str, Any]:
    return {
        "config_version": 1,
        "session_dir": session_dir,
        "workspace_root": "/work/space",
        "user_home": "/home/user",
        "harness_home": "/home/user/.config/crossguard",
        "git_dir": "/work/space/.git",
        "git_common_dir": "/work/space/.git",
        "root_session": "a" * 32,
        "profile": "default",
        "manifest_digest": "1" * 64,
        "pdp_socket_path": f"{session_dir}/pdp.sock",
        "git_path": "/usr/bin/git",
        "gitleaks_path": None,
        "gh_path": "/usr/bin/gh",
        "docker_path": None,
        "protected_files": ["pyproject.toml"],
        "human_approval_paths": [".github/**"],
        "secret_paths": [".env"],
        "mcp_servers": [
            {
                "name": "issues",
                "image": "ghcr.io/example/issues",
                "image_digest": "sha256:" + "2" * 64,
                "mounts": [{"source": "/work/space", "target": "/ws", "read_only": True}],
                "egress": [],
                "tools": {"view_issue": "3" * 64},
            }
        ],
    }


def _write_raw(session_dir: str, data: bytes) -> None:
    Path(session_dir, PROXY_CONFIG_NAME).write_bytes(data)


def _write_fields(directory: str, **changes: Any) -> None:
    fields = _fields(directory) | changes
    _write_raw(directory, json.dumps(fields).encode("utf-8"))


def test_a_config_round_trips_and_the_file_is_private(short_dir: str) -> None:
    config = ProxyConfig.model_validate(_fields(short_dir))
    path = write_proxy_config(config)
    assert path == os.path.join(short_dir, PROXY_CONFIG_NAME)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert read_proxy_config(short_dir) == config


def test_the_call_timeout_defaults_to_thirty_seconds(short_dir: str) -> None:
    assert ProxyConfig.model_validate(_fields(short_dir)).call_timeout_seconds == 30.0


@pytest.mark.parametrize("value", [0, -1, 300.5, 1000])
def test_a_call_timeout_outside_the_range_is_refused(short_dir: str, value: float) -> None:
    _write_fields(short_dir, call_timeout_seconds=value)
    with pytest.raises(ProxyConfigError):
        read_proxy_config(short_dir)


@pytest.mark.parametrize("value", [0.5, 300])
def test_a_call_timeout_inside_the_range_is_read(short_dir: str, value: float) -> None:
    _write_fields(short_dir, call_timeout_seconds=value)
    assert read_proxy_config(short_dir).call_timeout_seconds == value


def test_a_missing_file_is_refused(short_dir: str) -> None:
    with pytest.raises(ProxyConfigError):
        read_proxy_config(short_dir)


def test_a_symlinked_file_is_refused(short_dir: str, real_tmp: Path) -> None:
    real = real_tmp / "elsewhere.json"
    real.write_text(json.dumps(_fields(short_dir)), encoding="utf-8")
    os.symlink(real, os.path.join(short_dir, PROXY_CONFIG_NAME))
    with pytest.raises(ProxyConfigError):
        read_proxy_config(short_dir)


def test_a_file_over_one_mebibyte_is_refused(short_dir: str) -> None:
    _write_raw(short_dir, b" " * (CONFIG_MAX_BYTES + 1))
    with pytest.raises(ProxyConfigError, match="too large"):
        read_proxy_config(short_dir)


@pytest.mark.parametrize("data", [b"{not json", b"[]", b"", b"\xff"])
def test_invalid_json_is_refused(short_dir: str, data: bytes) -> None:
    _write_raw(short_dir, data)
    with pytest.raises(ProxyConfigError):
        read_proxy_config(short_dir)


@pytest.mark.parametrize(
    "field",
    [
        "workspace_root",
        "user_home",
        "harness_home",
        "git_dir",
        "git_common_dir",
        "pdp_socket_path",
        "git_path",
        "gitleaks_path",
        "gh_path",
        "docker_path",
    ],
)
def test_a_relative_path_in_any_path_field_is_refused(short_dir: str, field: str) -> None:
    _write_fields(short_dir, **{field: "relative/path"})
    with pytest.raises(ProxyConfigError):
        read_proxy_config(short_dir)


def test_a_relative_session_dir_is_refused(short_dir: str) -> None:
    _write_fields(short_dir, session_dir="relative/session")
    with pytest.raises(ProxyConfigError):
        read_proxy_config(short_dir)


@pytest.mark.parametrize("token", ["", "A" * 32, "a" * 31, "a" * 33, "g" * 32])
def test_a_root_session_that_is_not_32_hex_is_refused(short_dir: str, token: str) -> None:
    _write_fields(short_dir, root_session=token)
    with pytest.raises(ProxyConfigError):
        read_proxy_config(short_dir)


def test_a_session_dir_that_is_not_the_directory_read_is_refused(
    short_dir: str, real_tmp: Path
) -> None:
    other = real_tmp / "other"
    other.mkdir()
    _write_fields(short_dir, session_dir=str(other))
    with pytest.raises(ProxyConfigError, match="another session"):
        read_proxy_config(short_dir)


def test_an_unknown_key_is_refused(short_dir: str) -> None:
    _write_fields(short_dir, surprise=True)
    with pytest.raises(ProxyConfigError):
        read_proxy_config(short_dir)
