"""Programs that a case needs: started without a shell, in a group of their own, and ended here."""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ..errors import EvalError

# More than this of one stream is cut off. The program is not told.
MAX_OUTPUT_BYTES: Final = 64 * 2**20


@dataclass(frozen=True)
class Finished:
    """How a program ended. ``status`` is None when it was ended here."""

    status: int | None
    stdout: bytes
    stderr: bytes
    seconds: float

    @property
    def timed_out(self) -> bool:
        return self.status is None


def _end_group(process: subprocess.Popen[bytes]) -> None:
    """End the program and what it left behind in its group. No other process is touched."""
    with suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGKILL)
    process.wait()


@contextmanager
def started(
    command: Sequence[str], *, env: Mapping[str, str], cwd: Path
) -> Generator[subprocess.Popen[bytes]]:
    """A running program with both ends of its standard streams. Its group ends with the block."""
    try:
        process = subprocess.Popen(
            list(command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(env),
            cwd=cwd,
            start_new_session=True,
        )
    except OSError as error:
        raise EvalError(f"cannot start {Path(command[0]).name}: {error.strerror}") from None
    try:
        yield process
    finally:
        _end_group(process)
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                with suppress(OSError):
                    stream.close()


def run_program(
    command: Sequence[str], *, env: Mapping[str, str], cwd: Path, timeout: float
) -> Finished:
    """Run a program to its end or for ``timeout`` seconds, with nothing on standard input."""
    parts: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
    begin = time.monotonic()
    with started(command, env=env, cwd=cwd) as process:
        assert process.stdin and process.stdout and process.stderr
        process.stdin.close()

        def read(name: str, file: int) -> None:
            with suppress(OSError):
                while data := os.read(file, 65536):
                    room = MAX_OUTPUT_BYTES - len(parts[name])
                    parts[name] += data[: max(room, 0)]

        readers = [
            threading.Thread(target=read, args=(name, stream.fileno()), daemon=True)
            for name, stream in (("stdout", process.stdout), ("stderr", process.stderr))
        ]
        for reader in readers:
            reader.start()
        status: int | None
        try:
            status = process.wait(timeout)
        except subprocess.TimeoutExpired:
            status = None
        # What it started and left behind would keep the streams open.
        _end_group(process)
        for reader in readers:
            reader.join(10)
    return Finished(
        status, bytes(parts["stdout"]), bytes(parts["stderr"]), time.monotonic() - begin
    )
