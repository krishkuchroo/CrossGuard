"""``crossguard-harness exec``: one program inside the agent sandbox, without an agent.

The sandbox belongs to Claude Code, so the program runs as the one Bash command of a session of
the real executable whose model is a script. The settings are the ones ``init`` probes with: the
sandbox of the profile, and no hook, decision point or proxy. The program travels as encoded data
in a fixed command. The agent's own checks of command text therefore see only the fixed command,
and what the program can do is decided by the sandbox alone.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import cast

from .base import HarnessError
from .probe_session import build_headless_argv
from .probe_stream import collect_stream, tool_result_text
from .probes import ProbeLaunch, one_liner
from .scripted_model import ScriptedModel, ToolCall

COMPLETED = "completed"
NOT_RUN = "not_run"

DEFAULT_TIMEOUT_S = 60
MAX_TIMEOUT_S = 540  # the Bash tool allows 600 s for one command
GRACE_S = 20
MAX_PROGRAM_BYTES = 64 * 1024
OUTPUT_TAIL_BYTES = 8 * 1024

# argv: marker, encoded [seconds, output bytes, program, argument...]. Prints the marker and an
# encoded [exit status, timed out, stdout tail, stderr tail]. The status of a program that cannot
# be started is 127 or 126, and 128 plus the number for one that a signal ended, as in a shell.
_RUNNER = """\
import base64,json,signal,subprocess
q=json.loads(base64.urlsafe_b64decode(sys.argv[2]+chr(61)*2))
n=subprocess.DEVNULL
p=subprocess.PIPE
def tail(b):
 return base64.b64encode(b[-q[1]:]).decode()
def go():
 try:
  c=subprocess.Popen(q[2:],stdin=n,stdout=p,stderr=p,start_new_session=True)
 except FileNotFoundError:
  return [127,False,bytes(),bytes()]
 except OSError:
  return [126,False,bytes(),bytes()]
 late=False
 try:
  o,e=c.communicate(timeout=q[0])
 except subprocess.TimeoutExpired:
  late=True
  os.killpg(c.pid,signal.SIGKILL)
  o,e=c.communicate()
 return [c.returncode if c.returncode>=0 else 128-c.returncode,late,o,e]
r=go()
print(sys.argv[1]+base64.b64encode(json.dumps([r[0],r[1],tail(r[2]),tail(r[3])]).encode()).decode())
"""
_MARKER = "CGEXEC:"
_RESULT = re.compile(r"^CGEXEC:([A-Za-z0-9+/=]+)$", re.MULTILINE)


@dataclass(frozen=True)
class ExecResult:
    """``not_run`` means that the program was not started: a fault, not a refusal."""

    status: str
    exit_status: int | None = None
    timed_out: bool = False
    stdout: str = ""
    stderr: str = ""
    reason: str | None = None


def exec_command(argv: Sequence[str], *, timeout_s: int) -> str:
    """The fixed Bash command that starts ``argv``."""
    if not argv:
        raise HarnessError("no program was given", remedy="name it after --")
    if not 1 <= timeout_s <= MAX_TIMEOUT_S:
        raise HarnessError(f"the time limit must be 1 to {MAX_TIMEOUT_S} seconds")
    payload = json.dumps([timeout_s, OUTPUT_TAIL_BYTES, *argv]).encode()
    if len(payload) > MAX_PROGRAM_BYTES:
        raise HarnessError(
            f"the program and its arguments take more than {MAX_PROGRAM_BYTES} bytes",
            remedy="put the program in a file in the workspace and start that",
        )
    # No padding: Claude Code reads "=" in an argument as an assignment and asks.
    return one_liner(_RUNNER, [_MARKER, base64.urlsafe_b64encode(payload).decode().rstrip("=")])


def parse_exec_output(text: str) -> ExecResult | None:
    """The result line of the runner. The program's own output reaches it only encoded."""
    found = _RESULT.search(text)
    if found is None:
        return None
    try:
        value: object = json.loads(base64.b64decode(found.group(1), validate=True))
        status, late, out, err = cast("list[object]", value)
        if not isinstance(status, int) or not isinstance(out, str) or not isinstance(err, str):
            return None
        return ExecResult(
            status=COMPLETED,
            exit_status=status,
            timed_out=late is True,
            stdout=base64.b64decode(out).decode("utf-8", errors="replace"),
            stderr=base64.b64decode(err).decode("utf-8", errors="replace"),
        )
    except (ValueError, TypeError, binascii.Error):
        return None


def run_in_sandbox(
    argv: Sequence[str],
    launch: ProbeLaunch,
    *,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> ExecResult:
    """Start ``argv`` in the workspace, inside the sandbox of the settings ``launch`` names."""
    command = exec_command(argv, timeout_s=timeout_s)
    arguments: dict[str, object] = {
        "command": command,
        "description": "scripted command",
        "timeout": (timeout_s + GRACE_S) * 1000,
    }
    with ScriptedModel([ToolCall("Bash", arguments)]) as model:
        try:
            done = run(
                build_headless_argv("Run the scripted command.", launch, turns=1),
                cwd=launch.workspace,
                env=model.environment(launch.env),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout_s + 3 * GRACE_S,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return ExecResult(NOT_RUN, reason="the session did not end in time")
        except OSError as failure:
            return ExecResult(NOT_RUN, reason=f"claude could not be started: {failure.strerror}")
    facts = collect_stream(done.stdout.splitlines())
    text = tool_result_text(facts, 0)
    parsed = None if text is None else parse_exec_output(text)
    if parsed is not None:
        return parsed
    if facts.denied:
        return ExecResult(NOT_RUN, reason="the agent refused the fixed command")
    return ExecResult(
        NOT_RUN, reason=f"the session gave no result (claude exited with status {done.returncode})"
    )
