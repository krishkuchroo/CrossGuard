"""``run e6``: the frozen cases in two arms, each session in a closed container."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from ..agents.command import ONLY_CLOSED, Lab, Wanted, make_sessions, platform_label
from ..agents.loop import Result
from ..agents.results import TOOLS, AgentRun, Arm, Mode, Session
from ..agents.session import MAX_SECONDS, MAX_TURNS, agent_model
from ..errors import DataError, EvalError
from ..fetching import EvalContext, open_export
from ..runner import utc_today
from ..suites import agentdojo
from .boxed import BoxedTools, suite_tree
from .cases import DojoCase, DojoCaseList, ToolTask, load_case_list, make_case_list
from .pack import pack_digest


def drawn_cases(ctx: EvalContext) -> DojoCaseList:
    """The list that the rule gives for the fetched set. The set is read and not run."""
    pin, tree = open_export(ctx, agentdojo.SUITE)
    return make_case_list(pin, tree)


def run_tool_cases(
    ctx: EvalContext, results_dir: Path, wanted: Wanted, lab: Lab, say: Callable[[str], None]
) -> str | None:
    """Make the open sessions of e6. Gives a line that says what is missing, or None."""
    if wanted.image is None:
        raise EvalError(f"{Arm.TOOLS_OPEN.value} {ONLY_CLOSED}")
    frozen = load_case_list()
    if drawn_cases(ctx) != frozen:
        raise DataError("the list of cases that ships is not the one that the rule gives")
    model = agent_model()
    code = lab.code()
    box = lab.box(wanted.image, code)
    play = BoxedTools(box, model)
    _, root = open_export(ctx, agentdojo.SUITE)
    tree = suite_tree(root)

    def make(session: Session) -> Result:
        if not isinstance(session.case, DojoCase):
            raise AssertionError("not a case of e6")
        task = ToolTask(case=session.case, suite=frozen.suite, version=frozen.version)
        return play.tools(task, session.arm, tree)

    description = AgentRun(
        format=1,
        mode=Mode.TOOLS,
        list_sha256=frozen.sha256,
        code=code,
        agent_version=box.agent_version(),
        image=box.image,
        platform=platform_label(),
        jobs=wanted.jobs,
        model=model,
        max_turns=MAX_TURNS,
        max_seconds=MAX_SECONDS,
        pack_sha256=pack_digest(),
        started_on=utc_today(),
    )
    return make_sessions(results_dir, description, frozen, set(TOOLS), make, wanted, say)
