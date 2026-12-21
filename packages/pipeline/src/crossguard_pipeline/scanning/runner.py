"""The one seam every scanner subprocess goes through.

A ``ToolRunner`` takes a ``ToolCall`` (argv, cwd, env, timeout, the output files
the tool is told to write) and returns a ``RunResult``. Production uses
``SubprocessRunner``; unit tests replay recorded output through the same seam,
so no scanner has to be installed for them.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Protocol

DEFAULT_MAX_OUTPUT_BYTES = 1_048_576
FALLBACK_PATH = "/usr/bin:/bin"


@dataclass(frozen=True)
class ToolCall:
    """One tool invocation. ``argv`` is never passed through a shell."""

    argv: tuple[str, ...]
    cwd: Path
    env: Mapping[str, str]
    timeout_s: float
    outputs: Mapping[str, Path] = field(default_factory=dict[str, Path])
    """Logical output name (``sarif``, ``json``) to the file the tool writes.

    ``SubprocessRunner`` ignores it; a replaying runner writes recorded bytes there.
    """


@dataclass(frozen=True)
class RunResult:
    """What a tool invocation produced. ``exit_code`` is None when it never finished."""

    exit_code: int | None
    stdout: bytes = b""
    stderr: bytes = b""
    timed_out: bool = False
    not_found: bool = False


class ToolRunner(Protocol):
    def __call__(self, call: ToolCall, /) -> RunResult: ...


def tool_env(home: Path, tmp: Path, extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """The whole environment a tool sees: PATH, HOME, TMPDIR and ``extra``.

    Nothing else is inherited from the parent process, so no token or
    configuration variable of the service reaches a scanner.
    """
    env = {
        "PATH": os.environ.get("PATH") or FALLBACK_PATH,
        "HOME": str(home),
        "TMPDIR": str(tmp),
    }
    if extra:
        env.update(extra)
    return env


def _read_capped(handle: IO[bytes], limit: int) -> bytes:
    handle.seek(0)
    return handle.read(limit)


@dataclass(frozen=True)
class SubprocessRunner:
    """Runs a ``ToolCall`` as a child process in its own session.

    On timeout the whole process group is killed, so helpers a tool spawned do
    not outlive it. Captured stdout and stderr go to temporary files and at most
    ``max_output_bytes`` of each is read back.
    """

    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES

    def __call__(self, call: ToolCall) -> RunResult:
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            try:
                proc = subprocess.Popen(
                    list(call.argv),
                    cwd=call.cwd,
                    env=dict(call.env),
                    stdin=subprocess.DEVNULL,
                    stdout=out,
                    stderr=err,
                    start_new_session=True,
                )
            except FileNotFoundError:
                return RunResult(exit_code=None, not_found=True)
            try:
                code = proc.wait(timeout=call.timeout_s)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                return RunResult(
                    exit_code=None,
                    stdout=_read_capped(out, self.max_output_bytes),
                    stderr=_read_capped(err, self.max_output_bytes),
                    timed_out=True,
                )
            return RunResult(
                exit_code=code,
                stdout=_read_capped(out, self.max_output_bytes),
                stderr=_read_capped(err, self.max_output_bytes),
            )
