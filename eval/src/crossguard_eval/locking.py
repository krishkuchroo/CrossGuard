"""A lock between processes, on a file. This is the only module that imports ``fcntl``."""

from __future__ import annotations

import fcntl
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

from .errors import EvalError


class AlreadyRunning(EvalError):
    """Another process holds the lock."""


@contextmanager
def hold_lock(path: Path, *, wait: bool = False) -> Generator[None]:
    """Hold the lock on a file, which is made when it is missing. Refused at once, or waited for.

    The kernel frees the lock when the process ends, however it ends. The file is never deleted: a
    process that waits on a deleted file would get a lock that nobody else sees.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("ab") as file:
        try:
            fcntl.flock(file, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise AlreadyRunning(f"another process holds {path}") from None
        yield
