"""What a person was asked in this session, and what a yes is good for.

All of it is in the memory of the decision point: no file holds it, so no command can write it,
and after a restart nothing is approved. The decision point never sees the person's answer. It
sees that a call ran, which happens only after a yes; a no leaves no trace, and so no approval.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID

HANDOVER_SECONDS = 600.0
"""How long a call to a tool of the proxy may take from the hook to the proxy. The person answers
in between, so this is the time for the answer."""
MAX_WAITING = 256

NOT_SETTLED = "no"
SETTLED_BY_PERSON = "asked"
SETTLED_BEFORE = "before"


@dataclass(frozen=True)
class Question:
    """A shell command the person was asked about."""

    event_id: UUID
    tool: str
    fingerprint: str | None
    outside_count: int


@dataclass(frozen=True)
class Handover:
    """A call that the hook let go on to the proxy; ``question`` when a person had to say yes."""

    tool: str
    args_digest: str
    question: UUID | None
    expires: float


class Questions:
    """Keyed by the agent's id of a call, which is new for each call and stays with it."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._outside_count = 0
        self._asked: dict[str, Question] = {}
        self._approved: set[str] = set()
        self._handovers: dict[str, Handover] = {}

    def outside_came_in(self) -> None:
        """From now on no earlier approval of a command holds."""
        self._outside_count += 1
        self._approved.clear()

    def is_approved(self, fingerprint: str | None) -> bool:
        return fingerprint is not None and fingerprint in self._approved

    def ask(self, call_id: str, *, event_id: UUID, tool: str, fingerprint: str | None) -> None:
        self._asked[call_id] = Question(event_id, tool, fingerprint, self._outside_count)
        _drop_oldest(self._asked)

    def ran(self, call_id: str) -> Question | None:
        """The call ran: its command is approved, unless outside content came in meanwhile."""
        question = self._asked.pop(call_id, None)
        if (
            question is not None
            and question.fingerprint is not None
            and question.outside_count == self._outside_count
        ):
            self._approved.add(question.fingerprint)
        return question

    def hand_over(
        self, call_id: str, *, tool: str, args_digest: str, question: UUID | None
    ) -> None:
        expires = self._clock() + HANDOVER_SECONDS
        self._handovers[call_id] = Handover(tool, args_digest, question, expires)
        _drop_oldest(self._handovers)

    def take(self, call_id: str | None, *, tool: str, args_digest: str) -> Handover | None:
        """The handover for exactly this call. It is gone after the first try, also a wrong one."""
        found = None if call_id is None else self._handovers.pop(call_id, None)
        if found is None or (found.tool, found.args_digest) != (tool, args_digest):
            return None
        return found if self._clock() < found.expires else None


def _drop_oldest(waiting: dict[str, Question] | dict[str, Handover]) -> None:
    while len(waiting) > MAX_WAITING:
        del waiting[next(iter(waiting))]
