"""Absolute, symlink-resolved path handling and the harness-home rules.

Every path that reaches a generated file goes through ``check_abs_path`` or
``check_abs_glob``: a relative entry in a sandbox list is accepted by Claude Code
and does nothing, so a path that is not absolute and already resolved is refused.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from typing import Annotated

from pydantic import AfterValidator

from .base import HarnessError

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _check_common(value: str, what: str) -> None:
    if not os.path.isabs(value):
        raise ValueError(f"{what} must be absolute: {value!r}")
    if _CONTROL.search(value):
        raise ValueError(f"{what} must not hold control characters: {value!r}")
    if ".." in value.split("/"):
        raise ValueError(f"{what} must not hold a '..' segment: {value!r}")


def check_abs_path(value: str) -> str:
    """Return ``value`` if it is absolute and, where it exists, its own realpath."""
    _check_common(value, "path")
    if os.path.lexists(value) and os.path.realpath(value) != value:
        raise ValueError(
            f"path is not symlink-resolved: {value!r} resolves to {os.path.realpath(value)!r}"
        )
    return value


def check_abs_glob(value: str) -> str:
    """Apply the ``check_abs_path`` rules to the fixed prefix before the first glob segment."""
    _check_common(value, "glob")
    fixed: list[str] = []
    for segment in value.split("/"):
        if "*" in segment or "?" in segment:
            break
        fixed.append(segment)
    prefix = "/".join(fixed) or "/"
    if os.path.lexists(prefix) and os.path.realpath(prefix) != prefix:
        raise ValueError(
            f"glob prefix is not symlink-resolved: {prefix!r} resolves to "
            f"{os.path.realpath(prefix)!r}"
        )
    return value


AbsPath = Annotated[str, AfterValidator(check_abs_path)]
AbsGlob = Annotated[str, AfterValidator(check_abs_glob)]


def resolve_dir(path: str, *, what: str) -> str:
    """Return the realpath of ``path``; refuse when it is not an existing directory."""
    real = os.path.realpath(path)
    if not os.path.isdir(real):
        raise HarnessError(
            f"{what} {path!r} is not an existing directory",
            remedy=f"pass an existing directory for the {what}",
        )
    return real


def is_within(child: str, parent: str) -> bool:
    """True when ``child`` is ``parent`` or below it, compared on realpaths."""
    c = os.path.realpath(child)
    p = os.path.realpath(parent)
    try:
        return os.path.commonpath([c, p]) == p
    except ValueError:
        return False


def resolve_harness_home(
    *, explicit: str | None, environ: Mapping[str, str], user_home: str
) -> str:
    """Pick the harness home: explicit, then CROSSGUARD_HOME, then ~/.config/crossguard."""
    if explicit is not None:
        chosen = explicit
    elif environ.get("CROSSGUARD_HOME"):
        chosen = environ["CROSSGUARD_HOME"]
    else:
        chosen = os.path.join(user_home, ".config", "crossguard")
    return os.path.realpath(chosen)


def ensure_private_dir(path: str) -> str:
    """Create ``path`` with mode 0700, tightening an existing directory."""
    os.makedirs(path, exist_ok=True)
    os.chmod(path, 0o700)
    mode = os.stat(path).st_mode & 0o777
    if mode != 0o700:
        raise HarnessError(f"directory {path!r} has mode {mode:o}, expected 700")
    return path


def write_private_file(path: str, data: bytes) -> None:
    """Write ``data`` to ``path`` with mode 0600 through a temp file and an atomic rename."""
    tmp = path + ".tmp"
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        os.unlink(tmp)
        raise
    os.replace(tmp, path)
