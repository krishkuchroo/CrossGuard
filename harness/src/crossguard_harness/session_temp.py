"""The temp directory of one session, made by the launcher before the agent starts.

Left to itself the agent keeps the temp files of all sessions of an account in one directory. Then a
command reads what other sessions keep there. On Linux it also gets their proxy sockets, because the
list can name a socket only by a pattern, and bubblewrap does not start a command when one of the
paths it was given is gone: a session that ended at that moment made a command of another one fail.

With a directory for each session the list names nothing of any other. The agent takes it from
``CLAUDE_CODE_TMPDIR``, and on Linux makes its sockets below ``TMPDIR``, so both name it.

A launcher that is killed leaves the directory behind. A record in the harness home, which no
command can write, says which directory it was, down to the file number, and is locked for as long
as the launcher runs. A later launcher removes what fits such a record and nothing else.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import secrets
import shutil
import stat
import tempfile
import time
from collections.abc import Generator, Mapping, Sequence
from typing import Literal, NamedTuple, cast

from .base import HarnessError
from .paths import check_abs_path, ensure_private_dir, is_within

PREFIX = "cg-"
LONGEST_AGENT_DIR = 44
"""How long ``<directory>/claude-<user id>`` may be. With one character more the agent gives its
commands the directory of the account instead (measured with 2.1.353 on macOS)."""
STALE_SECONDS = 24 * 60 * 60
"""The agent of a launcher that was killed may go on; its directory is left alone for a day."""

_NAME = re.compile(re.escape(PREFIX) + r"[A-Za-z0-9_]{8}")
_FALLBACK = "/tmp"


class SessionTemp(NamedTuple):
    path: str
    note: str | None
    """Why the place that the person named is not used."""


def _agent_names() -> tuple[str, str]:
    return f"claude-{os.getuid()}", f"claude-host-{os.getuid()}"


def session_temp_reads(platform: Literal["darwin", "linux"], directory: str) -> tuple[str, ...]:
    """What a command may read in it: what the agent makes there for its commands.

    The first is the ``TMPDIR`` of every command. The second holds certificates and git settings
    that the agent gathered. On Linux the sockets are the way to the agent's network proxy.
    """
    entries = [f"{directory}/{name}" for name in _agent_names()]
    if platform == "linux":
        entries += [f"{directory}/claude-{kind}-*.sock" for kind in ("http", "socks")]
    return tuple(sorted(entries))


def _misfit(place: str, private: Sequence[str]) -> str | None:
    """Why no directory for a session can be made in ``place``, or None when it can."""
    if not os.path.isabs(place):
        return "it is not absolute"
    real = os.path.realpath(place)
    try:
        found = os.stat(real)
    except OSError:
        return "it is not a directory"
    if not stat.S_ISDIR(found.st_mode):
        return "it is not a directory"
    if any(is_within(real, root) for root in private):
        return "it is in a home, the harness home or the workspace, which commands do not read"
    name = f"/{PREFIX}{'x' * 8}/{_agent_names()[0]}"
    if len(real) + len(name) > LONGEST_AGENT_DIR:
        return "its path is too long for the agent"
    try:
        check_abs_path(real)
    except ValueError:
        return "its path holds a character that the sandbox reads as a pattern"
    others = found.st_mode & 0o022 and not found.st_mode & stat.S_ISVTX
    if others or found.st_uid not in (0, os.getuid()):
        return "others can change what is in it"
    if not os.access(real, os.W_OK | os.X_OK):
        return "it cannot be written"
    return None


def _choose(
    platform: Literal["darwin", "linux"], environ: Mapping[str, str], private: Sequence[str]
) -> tuple[str, str | None]:
    # On macOS the agent does not look at TMPDIR, which is set there for every login.
    names = ("CLAUDE_CODE_TMPDIR", "TMPDIR") if platform == "linux" else ("CLAUDE_CODE_TMPDIR",)
    note: str | None = None
    for name in names:
        place = environ.get(name)
        if not place:
            continue
        reason = _misfit(place, private)
        if reason is None:
            return os.path.realpath(place), note
        note = note or f"{name} {place} is not used for sessions: {reason}"
    reason = _misfit(_FALLBACK, private)
    if reason is not None:
        raise HarnessError(
            f"no temp directory for the session can be made in {_FALLBACK}: {reason}",
            remedy="set CLAUDE_CODE_TMPDIR to a short directory of your own outside every home",
        )
    return os.path.realpath(_FALLBACK), note


def _is_that(path: str, device: object, inode: object) -> bool:
    """Whether ``path`` is still the very directory that a launcher of this account made."""
    if _NAME.fullmatch(os.path.basename(path)) is None or not os.path.isabs(path):
        return False
    try:
        found = os.lstat(path)
    except OSError:
        return False
    same = (found.st_dev, found.st_ino) == (device, inode)
    return same and stat.S_ISDIR(found.st_mode) and found.st_uid == os.getuid()


def _remove(path: str, device: object, inode: object) -> bool:
    """Remove that directory; True when nothing of it is left."""
    if _is_that(path, device, inode):
        with contextlib.suppress(OSError):
            # A cache may hold directories without the right to write. By descriptor, so that a
            # command that still runs cannot put a link in the way.
            for _, _, _, opened in os.fwalk(path, follow_symlinks=False):
                with contextlib.suppress(OSError):
                    os.fchmod(opened, 0o700)
        shutil.rmtree(path, ignore_errors=True)
    return not _is_that(path, device, inode)


def _last_use(record: str, path: str) -> float:
    times = [os.lstat(record).st_mtime]
    for each in (path, os.path.join(path, _agent_names()[0])):
        with contextlib.suppress(OSError):
            times.append(os.lstat(each).st_mtime)
    return max(times)


def _remove_leftover(record: str) -> None:
    with open(os.open(record, os.O_RDONLY | os.O_NOFOLLOW), "rb") as handle:
        # Held by a launcher that still runs: BlockingIOError.
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        told: object = json.loads(handle.read())
        if not isinstance(told, dict):
            return
        facts = cast("dict[str, object]", told)
        path, device, inode = facts.get("path"), facts.get("device"), facts.get("inode")
        if not isinstance(path, str):
            return
        if _is_that(path, device, inode) and time.time() - _last_use(record, path) < STALE_SECONDS:
            return
        # When something else has the name now, it stays, and the record has nothing to say.
        if _remove(path, device, inode):
            os.unlink(record)


@contextlib.contextmanager
def session_temp(
    *,
    platform: Literal["darwin", "linux"],
    environ: Mapping[str, str],
    harness_home: str,
    private: Sequence[str],
) -> Generator[SessionTemp]:
    """A directory for one session, removed at the end. ``private`` are the places it is not in."""
    base, note = _choose(platform, environ, private)
    ensure_private_dir(harness_home)
    records = ensure_private_dir(os.path.join(harness_home, "temp"))
    for name in sorted(os.listdir(records)):
        with contextlib.suppress(OSError, ValueError):
            _remove_leftover(os.path.join(records, name))
    path = tempfile.mkdtemp(prefix=PREFIX, dir=base)
    made = os.lstat(path)
    record = os.path.join(records, f"{secrets.token_hex(16)}.json")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with open(os.open(record, flags, 0o600), "wb") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        facts = {"path": path, "device": made.st_dev, "inode": made.st_ino}
        handle.write(json.dumps(facts, sort_keys=True).encode("ascii"))
        handle.flush()
        try:
            yield SessionTemp(path, note)
        finally:
            if _remove(path, made.st_dev, made.st_ino):
                os.unlink(record)
