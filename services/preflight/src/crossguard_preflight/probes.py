"""The calls that ask the machine something. Every check takes them as a parameter.

Tests give fakes (``testing.fake_probes``), so no test needs a tool, a daemon or the network.
"""

from __future__ import annotations

import http.client
import json
import os
import selectors
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

MAX_OUTPUT_BYTES: Final = 64 * 1024
MAX_JSON_BYTES: Final = 1024 * 1024
_PASSED_ON: Final = ("PATH", "HOME", "TMPDIR")


@dataclass(frozen=True)
class CommandResult:
    """``code`` is None when the command could not be started or did not end."""

    code: int | None
    stdout: str
    missing: bool = False
    timed_out: bool = False


def _tool_env(environ: Mapping[str, str]) -> dict[str, str]:
    # a token in this process's environment is not handed to the tools that are asked
    return {k: v for k, v in environ.items() if k in _PASSED_ON or k.startswith("DOCKER_")}


def run_command(argv: Sequence[str], seconds: float) -> CommandResult:
    """Run a tool without a shell; at most 64 KiB of its output, its stderr dropped."""
    try:
        process = subprocess.Popen(
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=_tool_env(os.environ),
        )
    except FileNotFoundError:
        return CommandResult(None, "", missing=True)
    except OSError:
        return CommandResult(None, "")
    deadline = time.monotonic() + seconds
    output = bytearray()
    timed_out = False
    assert process.stdout is not None
    with process.stdout as stream, selectors.DefaultSelector() as selector:
        selector.register(stream, selectors.EVENT_READ)
        while len(output) < MAX_OUTPUT_BYTES:
            if not selector.select(max(0.0, deadline - time.monotonic())):
                timed_out = True
                break
            chunk = os.read(stream.fileno(), MAX_OUTPUT_BYTES - len(output))
            if not chunk:
                break
            output += chunk
    try:
        code: int | None = process.wait(0 if timed_out else max(0.0, deadline - time.monotonic()))
        timed_out = False
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        code, timed_out = None, True
    return CommandResult(code, output.decode("utf-8", "replace"), timed_out=timed_out)


def can_connect(host: str, port: int, seconds: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=seconds):
            return True
    except (OSError, ValueError):
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def get_json(url: str, seconds: float) -> object:
    """GET a JSON document: no proxy, no redirect, at most 1 MiB. ``OSError`` or ``ValueError``."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("not an http or https address")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(url, timeout=seconds) as answer:
            body = answer.read(MAX_JSON_BYTES + 1)
    except (urllib.error.URLError, http.client.HTTPException):
        raise OSError("no usable answer") from None
    if len(body) > MAX_JSON_BYTES:
        raise ValueError("the answer is too large")
    parsed: object = json.loads(body)
    return parsed


def disk_free(path: Path) -> int:
    return shutil.disk_usage(path).free


def _available_memory() -> int | None:
    from .machine import available_memory

    return available_memory()


@dataclass(frozen=True)
class Probes:
    run: Callable[[Sequence[str], float], CommandResult]
    connect: Callable[[str, int, float], bool]
    get_json: Callable[[str, float], object]
    disk_free: Callable[[Path], int]
    available_memory: Callable[[], int | None]
    environ: Mapping[str, str]


SYSTEM: Final = Probes(
    run=run_command,
    connect=can_connect,
    get_json=get_json,
    disk_free=disk_free,
    available_memory=_available_memory,
    environ=os.environ,
)
"""The real machine."""
