"""The session's MCP server command: copies bytes between its stdio and ``proxy.sock``.

Started as ``python -I -m crossguard_harness.proxy_relay --session-dir <abs>``. It imports
the standard library only, holds no credential and no logic, and parses no message: what the
client writes goes to the socket, what the socket returns goes to the client.
"""

from __future__ import annotations

import contextlib
import os
import socket
import sys
import threading
from collections.abc import Sequence

PROXY_SOCKET_NAME = "proxy.sock"
CONNECT_TIMEOUT_SECONDS = 5.0
_CHUNK = 65536
_PREFIX = "crossguard proxy relay: "


def _session_dir(argv: Sequence[str]) -> str | None:
    """The value of ``--session-dir`` when the arguments are exactly that option, else None."""
    if len(argv) == 2 and argv[0] == "--session-dir":
        return argv[1]
    if len(argv) == 1 and argv[0].startswith("--session-dir="):
        return argv[0].partition("=")[2]
    return None


def _pump_input(sock: socket.socket) -> None:
    """Copy this process's input to the socket; at the end of the input, close the send side."""
    try:
        while True:
            chunk = os.read(0, _CHUNK)
            if not chunk:
                break
            sock.sendall(chunk)
    except OSError:
        pass
    finally:
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_WR)


def _write_all(data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(1, view)
        view = view[written:]


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    session_dir = _session_dir(arguments)
    if session_dir is None or not os.path.isabs(session_dir):
        print(f"{_PREFIX}--session-dir must be an absolute path", file=sys.stderr)
        return 2
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(CONNECT_TIMEOUT_SECONDS)
        sock.connect(os.path.join(session_dir, PROXY_SOCKET_NAME))
        sock.settimeout(None)
    except OSError:
        sock.close()
        print(f"{_PREFIX}the proxy socket is not reachable", file=sys.stderr)
        return 1
    threading.Thread(target=_pump_input, args=(sock,), daemon=True).start()
    try:
        while True:
            chunk = sock.recv(_CHUNK)
            if not chunk:
                return 0
            _write_all(chunk)
    except OSError:
        return 0
    finally:
        sock.close()


if __name__ == "__main__":
    raise SystemExit(main())
