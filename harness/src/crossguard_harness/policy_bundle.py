"""Where the policy pack comes from, what version it is, and how a session gets its own copy.

The pack is never taken from the workspace: the agent can write there. It is resolved from
the harness checkout (or an explicit option), and a session copies it into its own private
directory and re-derives the version from the copy (D-14).
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from .base import HarnessError
from .paths import ensure_private_dir, is_within, write_private_file

VERSION_FILE = "VERSION"
SNAPSHOT_DIR_NAME = "policy-bundle"

_VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.-]{0,31}$")
_PASS_OPTION = "pass --policy-dir with the directory that holds VERSION and the .rego files"


def default_policy_dir() -> str:
    """The ``policy/`` directory beside this checkout of the harness."""
    candidate = os.path.realpath(Path(__file__).resolve().parents[3] / "policy")
    if not os.path.isdir(candidate):
        raise HarnessError(
            f"the policy directory {candidate!r} does not exist beside the harness package",
            remedy=_PASS_OPTION,
        )
    return candidate


def rego_files(policy_dir: str) -> tuple[str, ...]:
    """Sorted relative POSIX paths of every .rego file; a symlink anywhere is refused."""
    found: list[str] = []
    for current, dirnames, filenames in os.walk(policy_dir, followlinks=False):
        for name in [*dirnames, *filenames]:
            full = os.path.join(current, name)
            if os.path.islink(full):
                raise HarnessError(
                    f"the policy directory {policy_dir!r} holds a symlink: {full!r}",
                    remedy="replace the symlink with a regular file or directory",
                )
        for name in filenames:
            if name.endswith(".rego"):
                relative = os.path.relpath(os.path.join(current, name), policy_dir)
                found.append(Path(relative).as_posix())
    return tuple(sorted(found))


def _read_version(policy_dir: str) -> str:
    path = os.path.join(policy_dir, VERSION_FILE)
    try:
        with open(path, encoding="utf-8") as handle:
            version = handle.read().strip()
    except OSError as error:
        raise HarnessError(
            f"the policy directory {policy_dir!r} has no readable {VERSION_FILE} file",
            remedy=_PASS_OPTION,
        ) from error
    if not _VERSION.match(version):
        raise HarnessError(
            f"the {VERSION_FILE} file in {policy_dir!r} does not hold a version string",
            remedy="write a short version such as 0.1.0 on one line",
        )
    return version


def bundle_version(policy_dir: str) -> str:
    """``<VERSION>+sha256.<12 hex>``, derived from the sorted .rego files and their paths."""
    version = _read_version(policy_dir)
    digest = hashlib.sha256()
    for relative in rego_files(policy_dir):
        with open(os.path.join(policy_dir, relative), "rb") as handle:
            content = hashlib.sha256(handle.read()).hexdigest()
        digest.update(f"{relative}\0{content}\n".encode())
    return f"{version}+sha256.{digest.hexdigest()[:12]}"


def check_policy_dir(policy_dir: str, *, workspace_root: str) -> str:
    """The realpath of ``policy_dir``, refused when it is unusable or inside the workspace."""
    real = os.path.realpath(policy_dir)
    if is_within(real, workspace_root):
        raise HarnessError(
            f"the policy directory {real!r} is inside the workspace {workspace_root!r}",
            remedy="the policy pack is never taken from the workspace; " + _PASS_OPTION,
        )
    if not os.path.isdir(real):
        raise HarnessError(
            f"the policy directory {real!r} is not an existing directory", remedy=_PASS_OPTION
        )
    if not os.path.isfile(os.path.join(real, VERSION_FILE)):
        raise HarnessError(
            f"the policy directory {real!r} has no {VERSION_FILE} file", remedy=_PASS_OPTION
        )
    if not rego_files(real):
        raise HarnessError(
            f"the policy directory {real!r} holds no .rego file", remedy=_PASS_OPTION
        )
    return real


def snapshot_bundle(policy_dir: str, dest_dir: str) -> str:
    """Copy VERSION and every .rego into a private ``dest_dir``; return the copy's version."""
    source_version = bundle_version(policy_dir)
    ensure_private_dir(dest_dir)
    with open(os.path.join(policy_dir, VERSION_FILE), "rb") as handle:
        write_private_file(os.path.join(dest_dir, VERSION_FILE), handle.read())
    for relative in rego_files(policy_dir):
        target = os.path.join(dest_dir, relative)
        parent = os.path.dirname(relative)
        if parent:
            partial = dest_dir
            for part in parent.split("/"):
                partial = ensure_private_dir(os.path.join(partial, part))
        with open(os.path.join(policy_dir, relative), "rb") as handle:
            write_private_file(target, handle.read())
    copied_version = bundle_version(dest_dir)
    if copied_version != source_version:
        raise HarnessError(
            f"the copied policy bundle has version {copied_version}, expected {source_version}",
            remedy="remove the snapshot directory and start the session again",
        )
    return copied_version
