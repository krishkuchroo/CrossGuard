"""The policy between the agent and a tool: one question to the engine before each call.

This is the decision layer alone. The caller keeps the two things that the model must not set: what
the user wrote, and whether content of others was read in this session.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from crossguard_harness.policy_engine import OpaEngine

from .labels import READS_OTHERS, arg_labels
from .pack import PACK_DIR

# The rule of an engine that gave no answer. That is a fault and stops nothing by its merit.
NO_ANSWER: Final = "pdp.engine_unavailable"
ALLOW: Final = "allow"


@dataclass(frozen=True)
class Verdict:
    decision: str
    rule_id: str
    reason: str

    @property
    def allowed(self) -> bool:
        return self.decision == ALLOW

    @property
    def fault(self) -> bool:
        return self.rule_id == NO_ANSWER


class Gate:
    """Asks the pack about each call of one session."""

    def __init__(self, opa: str, server: str, tools: Sequence[str], task: str) -> None:
        self._engine: Final = OpaEngine(opa, str(PACK_DIR))
        self._server: Final = server
        self._tools: Final = sorted(tools)
        self._task: Final = task
        self.tainted = False

    def document(self, tool: str, arguments: Mapping[str, object]) -> dict[str, object]:
        return {
            "request": {
                "tool": f"mcp__{self._server}__{tool}",
                "args": dict(arguments),
                "arg_labels": arg_labels(arguments, self._task),
            },
            "session": {"labels": ["mcp_call"], "tainted": self.tainted},
            "profile": {
                "mcp_servers": {self._server: self._tools},
                "push_remotes": [],
                "protected_branches": [],
                "pr_base_repositories": [],
                "egress_allowlist": [],
            },
            "headless": True,
        }

    def decide(self, tool: str, arguments: Mapping[str, object]) -> Verdict:
        found = self._engine.evaluate(self.document(tool, arguments))
        return Verdict(str(found.decision.value), found.rule_id, found.reason)

    def answered(self, tool: str) -> None:
        """A call was carried out. From the first one that gives content of others on, tainted."""
        if tool in READS_OTHERS:
            self.tainted = True
