"""The temp directory of one session, made by the launcher before the agent starts.

Left to itself the agent keeps the temp files of all sessions of an account in one directory. Then a
command reads what other sessions keep there. On Linux it also gets their proxy sockets, because the
list can name a socket only by a pattern, and bubblewrap does not start a command when one of the
paths it was given is gone: a session that ended at that moment made a command of another one fail.

With a directory for each session the list names nothing of any other. The agent takes it from
``CLAUDE_CODE_TMPDIR``, and on Linux makes its sockets below ``TMPDIR``, so both name it.

A launcher that is killed leaves the directory behind. A record in the harness home, which no
command can write, says which directory it was, down to the file number, and is locked for as long
as the launcher runs. A later launcher removes what fits such a record and nothing else. Without
file locks there is no record, and nothing old is removed.
"""

from __future__ import annotations

import contextlib
import ctypes
import fcntl
import json
import os
import re
import secrets
import signal
import stat
import tempfile
import threading
import time
from collections.abc import Callable, Generator, Mapping, Sequence
from types import FrameType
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
_KEPT_FLAGS = stat.UF_IMMUTABLE | stat.UF_APPEND
_STAYS = "temp directory {} cannot be removed completely; remove what is left by hand"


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


def _give_rights(name: str, above: int) -> None:
    """Let the account into the directory ``name`` of ``above``; never into what a link leads to."""
    if os.chmod in os.supports_follow_symlinks:
        os.chmod(name, 0o700, dir_fd=above, follow_symlinks=False)
        return
    # Linux: a descriptor that needs no right, and the kernel's own way back to what it stands for.
    kind = getattr(os, "O_PATH", 0) | os.O_DIRECTORY | os.O_NOFOLLOW
    opened = os.open(name, kind, dir_fd=above)
    try:
        os.chmod(f"/proc/self/fd/{opened}", 0o700)
    finally:
        os.close(opened)


def _clear_flags(name: str, above: int, found: os.stat_result) -> None:
    """On macOS a command may mark a file so that nobody can remove it. A file with a second name
    is left alone: that name may be outside, and the flags belong to both."""
    flags: int = getattr(found, "st_flags", 0)
    if not flags & _KEPT_FLAGS or (stat.S_ISREG(found.st_mode) and found.st_nlink != 1):
        return
    opened = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=above)
    try:
        now = os.fstat(opened)
        if (now.st_dev, now.st_ino) == (found.st_dev, found.st_ino):
            ctypes.CDLL(None).fchflags(opened, flags & ~_KEPT_FLAGS)
    finally:
        os.close(opened)


def _empty(top: int) -> None:
    """Remove what is in the directory ``top``, as far as it goes.

    A directory inside another is moved up to ``top`` before it is emptied. So a deep tree needs two
    descriptors and not one for each level, and the way never leads up again, which could end
    outside while a command that still runs moves directories about. A link is removed, not
    followed, and what is mounted here is left.
    """
    device = os.fstat(top).st_dev
    waiting, moved = os.listdir(top), 0
    prefix = secrets.token_hex(8)

    def take(name: str, above: int) -> bool:
        """Remove ``name`` when it is no directory; else open it up and say so."""
        found = os.stat(name, dir_fd=above, follow_symlinks=False)
        if found.st_dev != device:
            return False
        _clear_flags(name, above, found)
        if not stat.S_ISDIR(found.st_mode):
            os.unlink(name, dir_fd=above)
            return False
        _give_rights(name, above)
        return True

    while waiting:
        name = waiting.pop()
        with contextlib.suppress(OSError):
            if not take(name, top):
                continue
            opened = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=top)
            try:
                for inner in os.listdir(opened):
                    with contextlib.suppress(OSError):
                        if take(inner, opened):
                            moved += 1
                            place = f"{prefix}-{moved}"
                            os.rename(inner, place, src_dir_fd=opened, dst_dir_fd=top)
                            waiting.append(place)
            finally:
                os.close(opened)
            os.rmdir(name, dir_fd=top)


def _remove(path: str, device: object, inode: object) -> bool:
    """Remove that directory; True when nothing of it is left."""
    if _is_that(path, device, inode):
        with contextlib.suppress(OSError):
            top = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                now = os.fstat(top)
                if (now.st_dev, now.st_ino) == (device, inode):
                    _empty(top)
            finally:
                os.close(top)
            os.rmdir(path)
    return not _is_that(path, device, inode)


def _last_use(record: str, path: str) -> float:
    times = [os.lstat(record).st_mtime]
    for each in (path, os.path.join(path, _agent_names()[0])):
        with contextlib.suppress(OSError):
            times.append(os.lstat(each).st_mtime)
    return max(times)


def _remove_leftover(record: str) -> str | None:
    """Remove what the record of a dead launcher names; the path when something of it stays."""
    with open(os.open(record, os.O_RDONLY | os.O_NOFOLLOW), "rb") as handle:
        # Held by a launcher that still runs: BlockingIOError.
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        told: object = json.loads(handle.read())
        if not isinstance(told, dict):
            return None
        facts = cast("dict[str, object]", told)
        path, device, inode = facts.get("path"), facts.get("device"), facts.get("inode")
        if not isinstance(path, str):
            return None
        if _is_that(path, device, inode) and time.time() - _last_use(record, path) < STALE_SECONDS:
            return None
        # When something else has the name now, it stays, and the record has nothing to say.
        if not _remove(path, device, inode):
            return path
        os.unlink(record)
        return None


def _write_record(records: str, path: str, made: os.stat_result) -> tuple[str, int] | None:
    """The record of a new directory and the descriptor that holds its lock.

    None where the file system knows no locks. Then there is no record: where locks work again, it
    would look like one of a launcher that is dead.
    """
    record = os.path.join(records, f"{secrets.token_hex(16)}.json")
    held = os.open(record, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(held, fcntl.LOCK_EX)
        except OSError:
            os.unlink(record)
            os.close(held)
            return None
        facts = {"path": path, "device": made.st_dev, "inode": made.st_ino}
        os.write(held, json.dumps(facts, sort_keys=True).encode("ascii"))
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(record)
        os.close(held)
        raise
    return record, held


def _no_tell(_line: str) -> None:
    return None


@contextlib.contextmanager
def session_temp(
    *,
    platform: Literal["darwin", "linux"],
    environ: Mapping[str, str],
    harness_home: str,
    private: Sequence[str],
    tell: Callable[[str], None] = _no_tell,
) -> Generator[SessionTemp]:
    """A directory for one session, removed at the end. ``private`` are the places it is not in.

    ``tell`` gets a line for what a person should know: what stays, and what is not cleaned up.
    """
    base, note = _choose(platform, environ, private)
    records = os.path.join(harness_home, "temp")
    path: str | None = None
    try:
        ensure_private_dir(harness_home)
        ensure_private_dir(records)
        path = tempfile.mkdtemp(prefix=PREFIX, dir=base)
        made = os.lstat(path)
        kept = _write_record(records, path, made)
    except BaseException as exc:
        if path is not None:
            with contextlib.suppress(OSError):
                os.rmdir(path)
        if not isinstance(exc, OSError):
            raise
        raise HarnessError(
            f"no temp directory for the session can be made: {exc.strerror or exc}",
            remedy=f"it needs room and the right to write in {base} and in {records}",
        ) from exc
    try:
        if kept is None:
            tell(
                f"no file locks in {records}: a temp directory that a killed session leaves in "
                f"{base} is not removed later"
            )
        else:
            for name in sorted(os.listdir(records)):
                with contextlib.suppress(OSError, ValueError):
                    stays = _remove_leftover(os.path.join(records, name))
                    if stays is not None:
                        tell(_STAYS.format(stays))
        yield SessionTemp(path, note)
    finally:
        gone = _remove(path, made.st_dev, made.st_ino)
        if not gone:
            tell(_STAYS.format(path))
        if kept is not None:
            record, held = kept
            if gone:
                with contextlib.suppress(OSError):
                    os.unlink(record)
            os.close(held)


@contextlib.contextmanager
def orderly_stop() -> Generator[None]:
    """Turn SIGTERM and SIGHUP into an exception, so that what was made is removed.

    Without this they end the launcher where it stands. One that is ignored, as by ``nohup``, stays
    ignored.
    """
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def stop(signum: int, _frame: FrameType | None) -> None:
        raise SystemExit(128 + signum)

    wanted = [
        each for each in (signal.SIGTERM, signal.SIGHUP) if signal.getsignal(each) is signal.SIG_DFL
    ]
    try:
        for each in wanted:
            signal.signal(each, stop)
        yield
    finally:
        for each in wanted:
            signal.signal(each, signal.SIG_DFL)
