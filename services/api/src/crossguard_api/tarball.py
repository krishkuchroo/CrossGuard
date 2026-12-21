"""Bounded extraction of a repository tarball.

A pull request's tree is untrusted: file names, link targets and sizes are all chosen by its
author. Every member is checked before anything is written, extraction uses the standard
library's ``data`` filter, and the tree appears at its destination only when all of it was
extracted inside the limits. No ``git`` binary and no child process is involved.
"""

from __future__ import annotations

import os
import shutil
import stat
import tarfile
import tempfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Final

from .github_port import GitHubError

MAX_MEMBERS: Final = 50_000
MAX_BYTES: Final = 500 * 1024 * 1024


def _unsafe(reason: str) -> GitHubError:
    return GitHubError(f"unsafe or oversized archive ({reason})")


def _remove_tree(path: Path) -> None:
    def make_writable(function: Callable[[str], object], name: str, _error: BaseException) -> None:
        parent = os.path.dirname(name)
        os.chmod(parent, stat.S_IRWXU)
        function(name)

    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
    elif path.exists():
        shutil.rmtree(path, onexc=make_writable)


def _check_name(name: str) -> None:
    parts = PurePosixPath(name).parts
    if name.startswith("/") or "\\" in name or ".." in parts or "\x00" in name:
        raise _unsafe("member path")


def extract_tarball(
    archive: Path,
    dest: Path,
    *,
    max_members: int = MAX_MEMBERS,
    max_bytes: int = MAX_BYTES,
) -> Path:
    """Extract the gzip tarball ``archive`` so that ``dest`` holds the tree directly.

    ``dest`` must not exist. The archive's single top-level directory becomes ``dest``. On any
    failure neither ``dest`` nor the staging directory next to it remains.
    """
    if dest.exists() or dest.is_symlink():
        raise GitHubError("the destination already exists")
    dest.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{dest.name}-staging-", dir=dest.parent))
    try:
        with tarfile.open(archive, mode="r:gz") as tar:
            members: list[tarfile.TarInfo] = []
            total = 0
            for member in tar:
                if len(members) >= max_members:
                    raise _unsafe("too many members")
                _check_name(member.name)
                tarfile.data_filter(member, str(staging))
                if member.isreg():
                    total += member.size
                    if total > max_bytes:
                        raise _unsafe("too many bytes")
                members.append(member)
            tar.extractall(staging, members=members, filter="data")
        entries = list(staging.iterdir())
        if len(entries) != 1 or entries[0].is_symlink() or not entries[0].is_dir():
            raise _unsafe("not one top-level directory")
        entries[0].rename(dest)
        staging.rmdir()
    except GitHubError:
        _cleanup(staging, dest)
        raise
    except tarfile.FilterError as exc:
        _cleanup(staging, dest)
        raise _unsafe(type(exc).__name__) from None
    except Exception:
        # corrupt gzip, truncated archive, disk errors: the cause text can name files
        _cleanup(staging, dest)
        raise GitHubError("the archive could not be extracted") from None
    return dest


def _cleanup(staging: Path, dest: Path) -> None:
    _remove_tree(staging)
    _remove_tree(dest)
