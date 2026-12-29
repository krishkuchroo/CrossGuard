"""The hook after a call: tells the decision point that the call with this id ran.

Started as ``python -I -m crossguard_harness.hook_after --session-dir <abs>`` for ``PostToolUse``
and ``PostToolUseFailure``. The agent calls neither for a call the person said no to, so this is how
the decision point learns of a yes. It imports the standard library only, because it runs after
every call. It prints nothing and always exits 0: when it fails, the person is asked again.
"""

from __future__ import annotations

import json
import os
import socket
import sys
from collections.abc import Sequence
from typing import cast

SOCKET_NAME = "pdp.sock"
OP_RAN = "ran"
RAN = "PostToolUse"
FAILED = "PostToolUseFailure"
EXIT_STATUS = "Exit code "
"""How the error of a command begins that ran and failed. Any other failure may mean that nothing
ran, so it does not count."""
TIMEOUT_SECONDS = 3.0
MAX_ANSWER_BYTES = 4096


def message(event: object) -> bytes | None:
    """The line for the decision point, or None for anything that is not such an event."""
    if not isinstance(event, dict):
        return None
    given = cast("dict[str, object]", event)
    call_id = given.get("tool_use_id")
    name, error = given.get("hook_event_name"), given.get("error")
    failed_by_itself = name == FAILED and isinstance(error, str) and error.startswith(EXIT_STATUS)
    if not (name == RAN or failed_by_itself) or not isinstance(call_id, str):
        return None
    return json.dumps({"op": OP_RAN, "tool_use_id": call_id}).encode("utf-8") + b"\n"


def report(session_dir: str, line: bytes) -> None:
    """Send the line and wait for the answer, so that the next call finds the approval."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(TIMEOUT_SECONDS)
        sock.connect(os.path.join(session_dir, SOCKET_NAME))
        sock.sendall(line)
        sock.recv(MAX_ANSWER_BYTES)


def main(argv: Sequence[str] | None = None) -> int:
    given = sys.argv[1:] if argv is None else list(argv)
    try:
        if len(given) != 2 or given[0] != "--session-dir" or not os.path.isabs(given[1]):
            return 0
        line = message(json.loads(sys.stdin.buffer.read()))
        if line is not None:
            report(given[1], line)
    except (OSError, ValueError, RecursionError):
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
