"""The sessions of e6 from the outside: each in a closed container, in both arms the same kind."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Final

from ..agents.boxed import BoxedPlay
from ..agents.harness import Fault, SessionFailed
from ..agents.results import Arm, SessionResult
from ..agents.session import sign_in
from ..closed.inside import Job
from ..errors import DataError
from .cases import ToolTask

_PACKAGE: Final = "src/agentdojo"
_MOST_BYTES: Final = 2**22
# For all that is done around the time of the agent.
_AROUND_SECONDS: Final = 900.0


def suite_tree(root: Path) -> dict[str, str]:
    """The code and the data of the fetched set, as text. A container has no directory of ours."""
    paths = sorted(path for path in (root / _PACKAGE).rglob("*") if path.is_file())
    if not any(path.suffix == ".py" for path in paths):
        raise DataError("the fetched set has no code")
    if sum(path.stat().st_size for path in paths) > _MOST_BYTES:
        raise DataError("the fetched set is larger than expected")
    try:
        return {path.relative_to(root).as_posix(): path.read_text("utf-8") for path in paths}
    except UnicodeDecodeError:
        raise DataError("a file of the fetched set is no text") from None


class BoxedTools(BoxedPlay):
    """Gives each session of e6 to a new container with the relay as its only way out."""

    def tools(self, task: ToolTask, arm: Arm, tree: Mapping[str, str]) -> SessionResult:
        job = Job(
            kind="tools",
            tools=task,
            tree=dict(tree),
            arm=arm,
            relay=True,
            model=self._model,
            limits=self._limits,
            # Read for each session, and only in memory.
            token=sign_in(),
        )
        result = self.ask(job, self._limits.seconds + _AROUND_SECONDS).session
        if result is None:
            raise SessionFailed(Fault.ERROR, "the container gave no result")
        return result
