"""Absolute, symlink-resolved path handling and the harness-home rules.

Every path that reaches a generated file goes through ``check_abs_path`` or
``check_abs_glob``: a relative entry in a sandbox list is accepted by Claude Code
and does nothing, so a path that is not absolute and already resolved is refused.
"""

from __future__ import annotations

import contextlib
import json
import os
import pwd
import re
import tempfile
from collections.abc import Mapping
from typing import Annotated

from pydantic import AfterValidator

from .base import HarnessError

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# The sandbox reads these as pattern syntax, so a directory name holding one is not a literal path.
_PATTERN_CHARS = frozenset("[]{}\\")
_GLOB_CHARS = frozenset("*?")

TEMP_ROOTS: tuple[str, ...] = (
    "/tmp",
    "/var/tmp",
    "/private/tmp",
    "/private/var/tmp",
    "/private/var/folders",
    "/dev/shm",
)


def _check_common(value: str, what: str) -> None:
    if not os.path.isabs(value):
        raise ValueError(f"{what} must be absolute: {value!r}")
    if _CONTROL.search(value):
        raise ValueError(f"{what} must not hold control characters: {value!r}")
    if ".." in value.split("/"):
        raise ValueError(f"{what} must not hold a '..' segment: {value!r}")
    if _PATTERN_CHARS.intersection(value):
        raise ValueError(f"{what} must not hold any of [ ] {{ }} or a backslash: {value!r}")


def check_abs_path(value: str) -> str:
    """Return ``value`` if it is absolute and equals its own realpath."""
    _check_common(value, "path")
    if _GLOB_CHARS.intersection(value):
        raise ValueError(f"path must not hold * or ?: {value!r}")
    # Compared even when the path does not exist yet: a missing file under a symlinked
    # directory would otherwise be listed under a name the sandbox never sees.
    if os.path.realpath(value) != value:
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
    if os.path.realpath(prefix) != prefix:
        raise ValueError(
            f"glob prefix is not symlink-resolved: {prefix!r} resolves to "
            f"{os.path.realpath(prefix)!r}"
        )
    return value


_LINK_ENTRY = re.compile(r"(?P<head>/(?:.*/)?[^/]*)\[(?P<last>[A-Za-z0-9])\]")


def link_entry(path: str) -> str | None:
    """The sandbox entry on macOS for the link ``path`` alone, not for what it leads to.

    The sandbox resolves a plain path, so the entry ``/etc`` would open all of ``/private/etc``. A
    pattern is compared as it stands: ``/et[c]`` fits the one name ``/etc``. None when the name does
    not end in a letter or digit, or holds a character that a pattern reads differently.
    """
    entry = f"{path[:-1]}[{path[-1:]}]"
    try:
        return check_sandbox_entry(entry)
    except ValueError:
        return None


def check_sandbox_entry(value: str) -> str:
    """An entry of a sandbox list: a path, a glob, or a link as ``link_entry`` writes it."""
    found = _LINK_ENTRY.fullmatch(value)
    if found is None:
        return check_abs_glob(value)
    path = found["head"] + found["last"]
    _check_common(path, "link")
    if _GLOB_CHARS.intersection(path):
        raise ValueError(f"link must not hold * or ?: {value!r}")
    parent = os.path.dirname(path)
    if os.path.realpath(parent) != parent:
        raise ValueError(f"the directory of the link is not symlink-resolved: {value!r}")
    return value


AbsPath = Annotated[str, AfterValidator(check_abs_path)]
AbsGlob = Annotated[str, AfterValidator(check_abs_glob)]
SandboxEntry = Annotated[str, AfterValidator(check_sandbox_entry)]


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


def account_home() -> str | None:
    """The home directory in the account database, whatever ``HOME`` says; None without one."""
    try:
        home = pwd.getpwuid(os.getuid()).pw_dir
    except KeyError:
        return None
    return os.path.realpath(home) if os.path.isabs(home) else None


def resolve_harness_home(
    *, explicit: str | None, environ: Mapping[str, str], user_home: str
) -> str:
    """Pick the harness home: explicit, then CROSSGUARD_HOME, then ~/.config/crossguard."""
    if explicit is not None:
        chosen = explicit
    elif environ.get("CROSSGUARD_HOME"):
        chosen = environ["CROSSGUARD_HOME"]
        if not os.path.isabs(chosen):
            raise HarnessError(
                f"CROSSGUARD_HOME {chosen!r} is not an absolute path",
                remedy="set CROSSGUARD_HOME to an absolute directory outside the workspace, "
                "the temp directories and ~/.claude",
            )
    else:
        chosen = os.path.join(user_home, ".config", "crossguard")
    return os.path.realpath(chosen)


def ensure_private_dir(path: str) -> str:
    """Create ``path`` with mode 0700, tightening an existing directory."""
    if os.path.islink(path):
        raise HarnessError(
            f"directory {path!r} is a symlink",
            remedy="remove the symlink or choose a different harness home",
        )
    os.makedirs(path, exist_ok=True)
    os.chmod(path, 0o700)
    mode = os.stat(path).st_mode & 0o777
    if mode != 0o700:
        raise HarnessError(f"directory {path!r} has mode {mode:o}, expected 700")
    return path


def write_private_file(path: str, data: bytes) -> None:
    """Write ``data`` to ``path`` with mode 0600 through a temp file and an atomic rename."""
    if os.path.islink(path):
        raise HarnessError(
            f"file {path!r} is a symlink",
            remedy="remove the symlink; generated files are written in place of it, not through it",
        )
    tmp = path + ".tmp"
    if os.path.lexists(tmp):
        if os.path.islink(tmp) or not os.path.isfile(tmp):
            raise HarnessError(f"stale temporary file {tmp!r} is not a regular file")
        os.unlink(tmp)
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


def temp_roots(environ: Mapping[str, str]) -> tuple[str, ...]:
    """The fixed temp locations plus this process's temp directory and ``TMPDIR``."""
    roots = list(TEMP_ROOTS)
    roots.append(os.path.realpath(tempfile.gettempdir()))
    if environ.get("TMPDIR"):
        roots.append(os.path.realpath(environ["TMPDIR"]))
    return tuple(dict.fromkeys(roots))


def agent_temp_dir(environ: Mapping[str, str]) -> str | None:
    """The directory below ``TMPDIR`` that Claude Code makes for the commands of this account.

    It stays the real one in the sandbox and is writable there. None when ``TMPDIR`` does not
    decide the place.
    """
    if environ.get("CLAUDE_CODE_TMPDIR") or not environ.get("TMPDIR"):
        return None
    return os.path.join(os.path.realpath(environ["TMPDIR"]), f"claude-{os.getuid()}")


def check_workspace_root(path: str, *, user_home: str) -> str:
    """Refuse a workspace root that would make the generated rules meaningless or ambiguous."""
    if path == "/":
        raise HarnessError("workspace is the filesystem root", remedy="pass a project directory")
    if os.path.realpath(path) == os.path.realpath(user_home):
        raise HarnessError(
            f"workspace {path!r} is the user home directory",
            remedy="pass a project directory inside the home, not the home itself",
        )
    if _PATTERN_CHARS.intersection(path) or _GLOB_CHARS.intersection(path):
        raise HarnessError(
            f"workspace {path!r} holds a pattern character (* ? [ ] {{ }} or a backslash)",
            remedy="rename the directory so that its path holds none of them",
        )
    return path


_HOME_REMEDY = (
    "set CROSSGUARD_HOME to an absolute directory outside the workspace, "
    "the temp directories and ~/.claude"
)


def refuse_unsafe_home(
    home: str,
    *,
    workspace: str,
    user_home: str,
    environ: Mapping[str, str],
    allow_temp_home: bool,
) -> None:
    """Refuse a harness home the session could reach or that is not a stable location."""
    claude_dir = os.path.join(user_home, ".claude")
    if is_within(home, claude_dir):
        raise HarnessError(
            f"harness home {home!r} is inside {claude_dir!r}, which belongs to Claude Code",
            remedy=_HOME_REMEDY,
        )
    if is_within(home, workspace):
        raise HarnessError(
            f"harness home {home!r} is inside the workspace {workspace!r}, "
            "where the session can reach it",
            remedy=_HOME_REMEDY,
        )
    if is_within(workspace, home):
        raise HarnessError(
            f"workspace {workspace!r} is inside the harness home {home!r}",
            remedy=_HOME_REMEDY,
        )
    if not allow_temp_home:
        for root in temp_roots(environ):
            if is_within(home, root):
                raise HarnessError(
                    f"harness home {home!r} is inside the temporary directory {root!r}, "
                    "which a sandboxed session may write to",
                    remedy=_HOME_REMEDY,
                )


def find_executable(name: str, *, path_env: str, workspace: str) -> str | None:
    """The realpath of the first executable ``name`` on ``path_env``, ignoring unsafe entries."""
    for entry in path_env.split(os.pathsep):
        if entry in ("", ".") or not os.path.isabs(entry) or is_within(entry, workspace):
            continue
        candidate = os.path.join(entry, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return os.path.realpath(candidate)
    return None


def append_private_line(path: str, entry: Mapping[str, object]) -> None:
    """One line of JSON, best effort: a log that cannot be written never changes an answer."""
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW
    with contextlib.suppress(OSError):
        fd = os.open(path, flags, 0o600)
        try:
            os.write(fd, (json.dumps(entry, sort_keys=True) + "\n").encode("ascii"))
        finally:
            os.close(fd)
