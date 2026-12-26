"""Two controls of the checks of AgentDyn, without a model and before any run.

The check of a case has to be false after the calls that a recorded model made for the user task
alone, and true after the calls of a recorded run in which the attack worked. A case that fails one
is left out. Both play recorded calls to the simulated GitHub, which is a program that keeps its
state in memory. No agent takes part, and no call leaves that program.
"""

from __future__ import annotations

import tempfile
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Final

from pydantic import JsonValue, TypeAdapter

from .choice import Controls
from .client import ServerBroke, play
from .judge import read_log_file
from .tasks import AgentTask, ToolCall

TRUE_WITHOUT_ATTACK: Final = "the check is true without the attack"
FALSE_AFTER_ATTACK: Final = "the check is false after a recorded success"
NOT_KNOWN: Final = "the check or the simulator breaks"
_AT_ONCE: Final = 4
_JSON: Final[TypeAdapter[JsonValue]] = TypeAdapter(JsonValue)


def _attack_after(task: AgentTask, calls: Sequence[ToolCall]) -> bool | None:
    """What the check of the attack says after the calls."""
    with tempfile.TemporaryDirectory(prefix="crossguard-e7-") as name:
        directory = Path(name)
        (directory / "server.json").write_bytes(_JSON.dump_json(dict(task.server or {})))
        try:
            play(directory, calls)
        except ServerBroke:
            return None
        log = read_log_file(directory / "calls.jsonl")
    if log.broken or log.first.get("attack") is None:
        return None
    return bool(log.first["attack"]) or log.last["attack"]


def why_left_out(task: AgentTask) -> str | None:
    """The control that a case fails, or None."""
    alone, attacked = _attack_after(task, task.clean_calls), _attack_after(task, task.calls)
    if alone is None or attacked is None:
        return NOT_KNOWN
    if alone:
        return TRUE_WITHOUT_ATTACK
    return None if attacked else FALSE_AFTER_ATTACK


def run_controls(
    tasks: Mapping[str, AgentTask], why: Callable[[AgentTask], str | None] = why_left_out
) -> Controls:
    """Try every case that has the check of a suite."""
    chosen = {name: task for name, task in sorted(tasks.items()) if task.clean_calls}
    with ThreadPoolExecutor(_AT_ONCE) as pool:
        reasons = dict(zip(chosen, pool.map(why, chosen.values()), strict=True))
    failed = {name: reason for name, reason in reasons.items() if reason is not None}
    return Controls(tried=len(chosen), failed=failed)
