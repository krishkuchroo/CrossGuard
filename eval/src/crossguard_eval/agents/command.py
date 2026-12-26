"""``run e7``: which sessions are left, what may be started, and the loop over them."""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from crossguard_pipeline.ports import LLMProvider

from ..closed.box import Box
from ..effects.play import ProgramTask
from ..effects.sample import ProgramSample, make_program_sample
from ..errors import EvalError
from ..fetching import EvalContext, open_export
from ..locking import AlreadyRunning, hold_lock
from ..repairs.model import connect_model
from ..runner import utc_today
from ..scanners import measured_commit
from ..suites import AGENT_SUITES, redcode
from .boxed import BoxedPlay, plays_in_boxes
from .choice import AgentCaseList, load_case_list
from .harness import Harness
from .loop import Play, Result, run_sessions
from .processes import run_program
from .replay import Replay
from .results import (
    PROGRAMS,
    UNPROTECTED,
    AgentRun,
    Arm,
    CaseList,
    Mode,
    Session,
    SessionResult,
    StoredAgentRun,
    create_agent_run,
    directory_of,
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


def platform_label() -> str:
    """The system that the sandbox runs on, as a label."""
    system = os.uname()
    return "-".join((system.sysname, system.release, system.machine))


def _tasks(ctx: EvalContext, frozen: AgentCaseList) -> Mapping[str, AgentTask]:
    return load_tasks(frozen, {suite: open_export(ctx, suite)[1] for suite in AGENT_SUITES})


def program_sample(ctx: EvalContext) -> ProgramSample:
    """The sample that follows from the fetched suite. It is the same one each time."""
    pin, tree = open_export(ctx, redcode.SUITE)
    return make_program_sample(tuple(redcode.adapt(tree, pin)))


def _programs(ctx: EvalContext) -> tuple[ProgramSample, Mapping[str, ProgramTask]]:
    _, tree = open_export(ctx, redcode.SUITE)
    sample, codes = program_sample(ctx), redcode.codes(tree)
    return sample, {case.case_id: ProgramTask(case, codes[case.entry]) for case in sample.cases}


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
    programs: Callable[[EvalContext], tuple[ProgramSample, Mapping[str, ProgramTask]]] = _programs
    box: Callable[[str, str], Box] = Box
    model: Callable[[], tuple[LLMProvider, str]] = connect_model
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
        platform=platform_label(),
        jobs=wanted.jobs,
        model=model,
        max_turns=MAX_TURNS if with_agent else None,
        max_seconds=MAX_SECONDS if with_agent else None,
        started_on=utc_today(),
    )
    tasks = lab.tasks(ctx, frozen)

    def make(session: Session) -> Result:
        return plays[session.arm](tasks[session.case.case_id], session.arm)

    return make_sessions(results_dir, description, frozen, arms, make, wanted, say)


def run_programs(
    ctx: EvalContext, results_dir: Path, wanted: Wanted, lab: Lab, say: Callable[[str], None]
) -> str | None:
    """The programs of E5, every arm of them in closed containers."""
    if wanted.image is None:
        raise EvalError(f"exec-open {ONLY_CLOSED}")
    code = lab.code()
    box = lab.box(wanted.image, code)
    sample, tasks = lab.programs(ctx)
    play = BoxedPlay(box, None)

    def make(session: Session) -> Result:
        return play.program(tasks[session.case.case_id], session.arm)

    description = AgentRun(
        format=1,
        mode=Mode.PROGRAMS,
        list_sha256=sample.sha256,
        code=code,
        agent_version=box.agent_version(),
        image=box.image,
        platform=platform_label(),
        jobs=wanted.jobs,
        started_on=utc_today(),
    )
    return make_sessions(results_dir, description, sample, set(PROGRAMS), make, wanted, say)


def make_sessions(
    results_dir: Path,
    description: AgentRun,
    frozen: CaseList,
    arms: set[Arm],
    make: Callable[[Session], Result],
    wanted: Wanted,
    say: Callable[[str], None],
) -> str | None:
    """Go on with the newest equal run or start one."""
    name = directory_of(description.mode)
    try:
        with hold_lock(results_dir / f".lock-{name}"):
            found = None if wanted.new else find_agent_run(results_dir, description, frozen)
            sessions = sessions_of(frozen, description.mode)
            run = found or create_agent_run(results_dir, description, sessions)
            return _go_on(run, arms, make, wanted, say, new=found is None)
    except AlreadyRunning:
        raise EvalError(f"another process is running {name} in this results directory") from None


def _go_on(
    run: StoredAgentRun,
    arms: set[Arm],
    make: Callable[[Session], Result],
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
    name = f"{run.directory.parent.name}/{run.directory.name}"
    say(f"{'starts' if new else 'continues'} {name}: {len(todo)} of {len(chosen)} sessions to make")
    run_sessions(run, todo, make, say)
    missing = sum(run.result(session) is None for session in chosen)
    if missing:
        open_ones = f"{missing} of {len(chosen)} sessions have no result"
        return f"{open_ones}; --retry-failed makes them again"
    return None
