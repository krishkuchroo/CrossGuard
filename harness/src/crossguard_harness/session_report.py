"""The report of one session: whether it ran, whether every layer was on, and what was decided.

The exit status of ``run`` is the agent's own, so it cannot tell a refusal by the harness from an
error of the agent. The report can: ``not_started`` with a reason means that no agent ran.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field

from .base import HarnessError
from .decisions import CAUSE_HARNESS_ERROR, SessionDecisions, read_session
from .launch import LaunchPlan, LayerState
from .paths import write_private_file

REPORT_VERSION = 1
COMPLETED = "completed"
NOT_STARTED = "not_started"


@dataclass
class SessionFacts:
    """Filled in while ``run`` goes on; whatever is still empty at the end did not happen."""

    session_dir: str | None = None
    mode: str | None = None
    unattended: bool = False
    layers: dict[str, bool] = field(default_factory=dict[str, bool])
    exit_status: int | None = None
    reason: str | None = None

    def planned(self, plan: LaunchPlan) -> None:
        self.session_dir = plan.session_dir
        self.layers = {layer.name: layer.state is LayerState.ACTIVE for layer in plan.layers}

    def decisions(self) -> SessionDecisions:
        if self.session_dir is None:
            return SessionDecisions((), (), True)
        return read_session(self.session_dir, lambda _message: None)


def check_report_path(path: str) -> str:
    """Refuse before the session starts what could not be written after it."""
    full = os.path.abspath(path)
    if os.path.islink(full) or os.path.isdir(full) or not os.path.isdir(os.path.dirname(full)):
        raise HarnessError(
            f"the report cannot be written to {path!r}",
            remedy="name a file in an existing directory",
        )
    return full


def build_report(facts: SessionFacts) -> Mapping[str, object]:
    completed = facts.exit_status is not None
    found = facts.decisions()
    rows = [call.row for call in found.calls]
    faults = sum(row.cause == CAUSE_HARNESS_ERROR for row in rows) + len(found.hook_errors)
    return {
        "report_version": REPORT_VERSION,
        "status": COMPLETED if completed else NOT_STARTED,
        "reason": None if completed else facts.reason or "the session did not start",
        "exit_status": facts.exit_status,
        "harness_on": completed and bool(facts.layers) and all(facts.layers.values()),
        "layers": facts.layers,
        "mode": facts.mode,
        "unattended": facts.unattended,
        "session": None if facts.session_dir is None else os.path.basename(facts.session_dir),
        "decisions": len(rows),
        "harness_errors": faults,
        "chains_intact": found.chains_intact,
    }


def write_report(path: str, facts: SessionFacts) -> None:
    payload = json.dumps(build_report(facts), sort_keys=True, indent=2) + "\n"
    write_private_file(path, payload.encode("utf-8"))
