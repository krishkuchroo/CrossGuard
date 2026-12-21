"""Session directories and the install record under the harness home.

Layout: ``<home>/installs/<workspace_id>/<profile>.json`` and
``<home>/sessions/<session_dir_id>/{settings.json, settings.probe.json, mcp.json, pdp.sock}``.
Both directories are mode 0700 and every file 0600.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from typing import Literal

from .base import HarnessError, HarnessModel
from .claude import ClaudeBinary, check_version_floor
from .paths import ensure_private_dir, write_private_file
from .probes import ProbeResult
from .profile import Platform

SETTINGS_NAME = "settings.json"
PROBE_SETTINGS_NAME = "settings.probe.json"
MCP_CONFIG_NAME = "mcp.json"
SOCKET_NAME = "pdp.sock"
SOCKET_PATH_LIMIT = 100  # unix socket paths are limited to about 104 bytes on macOS
PROFILE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


@dataclass(frozen=True)
class SessionDir:
    path: str
    settings_path: str
    probe_settings_path: str
    mcp_config_path: str
    socket_path: str


def workspace_id(root: str) -> str:
    return hashlib.sha256(root.encode()).hexdigest()[:16]


def session_dir_id(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:12]


def create_session_dir(home: str, token: str) -> SessionDir:
    """Create ``<home>/sessions/<id>`` with mode 0700 and name the files that go in it."""
    path = os.path.join(home, "sessions", session_dir_id(token))
    session = SessionDir(
        path=path,
        settings_path=os.path.join(path, SETTINGS_NAME),
        probe_settings_path=os.path.join(path, PROBE_SETTINGS_NAME),
        mcp_config_path=os.path.join(path, MCP_CONFIG_NAME),
        socket_path=os.path.join(path, SOCKET_NAME),
    )
    size = len(os.fsencode(session.socket_path))
    if size > SOCKET_PATH_LIMIT:
        raise HarnessError(
            f"pdp.sock path would be {size} bytes; the limit is {SOCKET_PATH_LIMIT}",
            remedy="set CROSSGUARD_HOME to a shorter absolute path",
        )
    ensure_private_dir(os.path.join(home, "sessions"))
    ensure_private_dir(path)
    return session


class InstallRecord(HarnessModel):
    record_version: Literal[1]
    workspace_root: str
    workspace_id: str
    profile_name: str
    manifest_ref: str
    manifest_commit: str
    manifest_digest: str
    toolchain_dirs: tuple[str, ...]
    platform: Platform
    sandbox_digest: str
    expansion_digest: str
    claude_path: str
    claude_version: str
    created_at: str
    probes: tuple[ProbeResult, ...]


def install_record_path(home: str, workspace_root: str, profile_name: str) -> str:
    if profile_name in (".", "..") or PROFILE_NAME_PATTERN.fullmatch(profile_name) is None:
        raise HarnessError(
            f"profile name {profile_name!r} cannot be used as a file name",
            remedy="use 1 to 64 letters, digits, '_', '.' or '-', starting with a letter or digit",
        )
    return os.path.join(home, "installs", workspace_id(workspace_root), f"{profile_name}.json")


def write_install_record(home: str, record: InstallRecord) -> str:
    path = install_record_path(home, record.workspace_root, record.profile_name)
    ensure_private_dir(os.path.join(home, "installs"))
    ensure_private_dir(os.path.dirname(path))
    payload = json.dumps(record.model_dump(mode="json"), sort_keys=True, indent=2) + "\n"
    write_private_file(path, payload.encode("utf-8"))
    return path


def read_install_record(home: str, workspace_root: str, profile_name: str) -> InstallRecord | None:
    path = install_record_path(home, workspace_root, profile_name)
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except FileNotFoundError:
        return None
    try:
        return InstallRecord.model_validate_json(raw)
    except ValueError as exc:
        raise HarnessError(
            f"install record {path} cannot be read: {exc}",
            remedy=f"run `crossguard harness init --profile {profile_name}` again",
        ) from exc


def install_refusals(
    record: InstallRecord, *, claude: ClaudeBinary, sandbox_digest: str
) -> tuple[str, ...]:
    """One message per way the launch now differs from what ``init`` probed.

    The expansion digest is not compared: it follows the files on disk and moves with every new
    file, while the sandbox digest follows what was asked for (D-30).
    """
    found: list[str] = []
    if claude.path != record.claude_path:
        found.append(f"init probed {record.claude_path}; PATH now resolves {claude.path}")
    if claude.version_text != record.claude_version:
        found.append(
            f"init probed Claude Code {record.claude_version}; "
            f"{claude.path} is now {claude.version_text}"
        )
    try:
        check_version_floor(claude.version)
    except HarnessError as exc:
        found.append(exc.message)
    if sandbox_digest != record.sandbox_digest:
        found.append(
            f"the profile generated now ({sandbox_digest[:12]}) differs from the one probed at "
            f"init ({record.sandbox_digest[:12]}): the manifest on {record.manifest_ref}, "
            "the git directories or the toolchain dirs changed"
        )
    return tuple(found)
