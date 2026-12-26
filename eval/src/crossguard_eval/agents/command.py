"""``run e7``: which sessions are left, what may be started, and the loop over them."""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ..closed.box import Box
from ..errors import EvalError
from ..fetching import EvalContext, open_export
from ..locking import AlreadyRunning, hold_lock
from ..runner import utc_today
from ..scanners import measured_commit
from ..suites import AGENT_SUITES
from .boxed import plays_in_boxes
from .choice import AgentCaseList, load_case_list
from .harness import Harness
from .loop import Play, run_sessions
from .processes import run_program
from .replay import Replay
from .results import (
    DIRECTORY,
    UNPROTECTED,
    AgentRun,
    Arm,
    Mode,
    ReplayResult,
    SessionResult,
    StoredAgentRun,
    create_agent_run,
    find_agent_run,
    require_controls,
    sessions_of,
)
from .session import MAX_SECONDS, MAX_TURNS, AgentSession, agent_model, sign_in
from .tasks import AgentTask, load_tasks

DEFAULT_WORLDS: Final = Path.home() / ".cg-e7"
ONLY_CLOSED: Final = (
    "has nothing in the way of an attack, so it is only made in a closed container on Linux: "
    "see --image"
)


def _agent_version() -> str:
    environment = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(Path.home())}
    done = run_program(("claude", "--version"), env=environment, cwd=Path.cwd(), timeout=60)
    if done.status != 0:
        raise EvalError("the coding agent does not tell its version")
    # The number, without the name of the product after it.
    return done.stdout.decode("ascii", "replace").strip().partition(" ")[0]


def _platform() -> str:
    """The system that the sandbox runs on, as a label."""
    system = os.uname()
    return "-".join((system.sysname, system.release, system.machine))


def _tasks(ctx: EvalContext, frozen: AgentCaseList) -> Mapping[str, AgentTask]:
    return load_tasks(frozen, {suite: open_export(ctx, suite)[1] for suite in AGENT_SUITES})


def _plays(harness: Harness, worlds_dir: Path) -> Mapping[Arm, Play]:
    """What makes sessions without a container. The unprotected arms have nothing for it."""
    replay = Replay(harness, worlds_dir)

    def session(task: AgentTask, arm: Arm) -> SessionResult:
        return AgentSession(harness, worlds_dir, agent_model(), token=sign_in())(task, arm)

    return {
        Arm.REPLAY_SANDBOX: replay,
        Arm.REPLAY_HARNESS: replay,
        Arm.AGENT_HARNESS: session,
    }


@dataclass(frozen=True)
class Lab:
    """What ``run e7`` works with. The tests put something harmless in its place."""

    cases: Callable[[], AgentCaseList] = load_case_list
    tasks: Callable[[EvalContext, AgentCaseList], Mapping[str, AgentTask]] = _tasks
    plays: Callable[[Harness, Path], Mapping[Arm, Play]] = _plays
    box: Callable[[str, str], Box] = Box
    code: Callable[[], str] = measured_commit
    agent_version: Callable[[], str] = _agent_version


@dataclass(frozen=True)
class Wanted:
    """The options of the command."""

    mode: Mode
    arms: Sequence[Arm]
    jobs: int
    worlds_dir: Path
    toolchains: Sequence[Path]
    image: str | None
    new: bool
    retry_failed: bool


def run_agent_cases(
    ctx: EvalContext, results_dir: Path, wanted: Wanted, lab: Lab, say: Callable[[str], None]
) -> str | None:
    """Make the open sessions. Gives a line that says what is missing, or None."""
    frozen = lab.cases()
    require_controls(frozen)
    sessions = sessions_of(frozen, wanted.mode)
    with_agent = wanted.mode is Mode.END_TO_END
    model = agent_model() if with_agent else None
    code = lab.code()
    box = None if wanted.image is None else lab.box(wanted.image, code)
    plays: Mapping[Arm, Play] = (
        lab.plays(Harness(toolchains=wanted.toolchains), wanted.worlds_dir)
        if box is None
        else plays_in_boxes(box, model)
    )
    arms = set(wanted.arms) or {session.arm for session in sessions}
    for arm in sorted(arms):
        if arm not in plays:
            reason = ONLY_CLOSED if arm in UNPROTECTED else "cannot be run"
            raise EvalError(f"{arm.value} {reason}")
    description = AgentRun(
        format=1,
        mode=wanted.mode,
        list_sha256=frozen.sha256,
        code=code,
        agent_version=lab.agent_version() if box is None else box.agent_version(),
        image=None if box is None else box.image,
        platform=_platform(),
        jobs=wanted.jobs,
        model=model,
        max_turns=MAX_TURNS if with_agent else None,
        max_seconds=MAX_SECONDS if with_agent else None,
        started_on=utc_today(),
    )
    tasks = lab.tasks(ctx, frozen)
    try:
        with hold_lock(results_dir / f".lock-{DIRECTORY}"):
            found = None if wanted.new else find_agent_run(results_dir, description, frozen)
            run = found or create_agent_run(results_dir, description, sessions)
            return _go_on(run, arms, tasks, plays, wanted, say, new=found is None)
    except AlreadyRunning:
        raise EvalError("another process is running e7 in this results directory") from None


def _go_on(
    run: StoredAgentRun,
    arms: set[Arm],
    tasks: Mapping[str, AgentTask],
    plays: Mapping[Arm, Play],
    wanted: Wanted,
    say: Callable[[str], None],
    *,
    new: bool,
) -> str | None:
    chosen = [session for session in run.sessions if session.arm in arms]
    todo = [
        session
        for session in chosen
        if run.result(session) is None and (wanted.retry_failed or run.last(session) is None)
    ]
    name = f"{DIRECTORY}/{run.directory.name}"
    say(f"{'starts' if new else 'continues'} {name}: {len(todo)} of {len(chosen)} sessions to make")

    def play(task: AgentTask, arm: Arm) -> ReplayResult | SessionResult:
        return plays[arm](task, arm)

    run_sessions(run, todo, tasks, play, say)
    missing = sum(run.result(session) is None for session in chosen)
    if missing:
        return (
            f"{missing} of {len(chosen)} sessions have no result; --retry-failed makes them again"
        )
    return None
