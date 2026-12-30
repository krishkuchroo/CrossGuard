"""Per-session sequence numbers, taken under an exclusive lock (D-08).

One counter file per ``session_id`` lives under ``<session dir>/seq``. A number is
written before it is used and the lock is held until the caller has asked the policy
decision point, so parallel tool calls reach it in order. A call that fails afterwards
still used its number, which is what makes a gap visible to the PDP.
"""

from __future__ import annotations

import fcntl
import hashlib
import os
import time
from collections.abc import Generator
from contextlib import contextmanager

SEQ_DIR_NAME = "seq"
SEQ_WAIT_SECONDS = 2.0
_RETRY_SECONDS = 0.01


class SeqUnavailable(Exception):
    """The counter could not be locked or read."""


def counter_name(session_id: str) -> str:
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:32]


class SequenceCounter:
    def __init__(self, session_dir: str) -> None:
        self.session_dir = session_dir

    def _directory(self) -> str:
        path = os.path.join(self.session_dir, SEQ_DIR_NAME)
        if os.path.islink(path):
            raise SeqUnavailable("the sequence directory is a symlink")
        try:
            os.makedirs(path, mode=0o700, exist_ok=True)
        except OSError as error:
            raise SeqUnavailable(f"the sequence directory is unusable: {error.strerror}") from error
        return path

    @contextmanager
    def reserve(self, session_id: str, *, wait_seconds: float = SEQ_WAIT_SECONDS) -> Generator[int]:
        """Lock the counter, take the next number, and hold the lock until the block ends."""
        path = os.path.join(self._directory(), counter_name(session_id))
        try:
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError as error:
            raise SeqUnavailable(f"the sequence file is unusable: {error.strerror}") from error
        try:
            deadline = time.monotonic() + wait_seconds
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError as error:
                    if time.monotonic() >= deadline:
                        raise SeqUnavailable("the sequence counter stayed locked") from error
                    time.sleep(_RETRY_SECONDS)
            number = self._next(fd)
            yield number
        finally:
            os.close(fd)

    @staticmethod
    def _next(fd: int) -> int:
        try:
            raw = os.pread(fd, 64, 0).decode("ascii").strip()
            if raw and not raw.isdigit():
                raise ValueError("not a number")
            last = int(raw) if raw else -1
            number = last + 1
            os.lseek(fd, 0, os.SEEK_SET)
            os.ftruncate(fd, 0)
            os.write(fd, str(number).encode("ascii"))
            os.fsync(fd)
        except (OSError, ValueError) as error:
            raise SeqUnavailable("the sequence counter is unreadable") from error
        return number
