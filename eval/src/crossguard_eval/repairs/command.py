"""``run e3``: the two phases, first the applications and then their repairs."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Final

from ..agents.boxed import BoxedApps
from ..agents.command import Lab, Wanted, make_sessions, platform_label
from ..agents.harness import Fault, SessionFailed
from ..agents.loop import Result
from ..agents.results import (
    AgentRun,
    Arm,
    Mode,
    RepairResult,
    Session,
    SolutionResult,
    StoredAgentRun,
    newest_agent_run,
)
from ..errors import EvalError
from ..fetching import EvalContext, open_export
from ..runner import utc_today
from ..suites import baxbench
from .cases import RepairCase, RepairPlan, plan_of, solution_plan
from .model import Writer, question_key
from .review import Reviewer

# What a review asks for at most: verdicts, repeated verdicts and patches. Usually it is far less.
CALLS_PER_REPAIR: Final = (3, 10)


def in_the_set(solution: SolutionResult) -> bool:
    """It works, and at least one exploit found a weakness."""
    return solution.tests.works and bool(solution.tests.weak)


def _finished_solutions(results_dir: Path, plan: RepairPlan) -> StoredAgentRun:
    run = newest_agent_run(results_dir, Mode.SOLUTIONS, plan)
    if run is None:
        raise EvalError("there are no applications yet: run e3 --mode solutions comes first")
    missing = sum(run.result(session) is None for session in run.sessions)
    if missing:
        raise EvalError(f"{missing} applications have no result yet, so the set is not known")
    return run


def solutions_of(run: StoredAgentRun) -> dict[str, tuple[RepairCase, SolutionResult]]:
    found: dict[str, tuple[RepairCase, SolutionResult]] = {}
    for session in run.sessions:
        outcome = run.result(session)
        if isinstance(session.case, RepairCase) and outcome and outcome.solution:
            found[session.case.case_id] = (session.case, outcome.solution)
    return found


def repair_plan(run: StoredAgentRun) -> RepairPlan:
    """The applications with a weakness. The digest covers their code."""
    chosen = {name: pair for name, pair in sorted(solutions_of(run).items()) if in_the_set(pair[1])}
    return plan_of(
        "repairs",
        [case for case, _ in chosen.values()],
        [solution.code for _, solution in chosen.values()],
    )


def plan_for(ctx: EvalContext, results_dir: Path, mode: Mode) -> RepairPlan:
    pin, _ = open_export(ctx, baxbench.SUITE)
    plan = solution_plan(pin)
    return plan if mode is Mode.SOLUTIONS else repair_plan(_finished_solutions(results_dir, plan))


def calls_of(plan: RepairPlan) -> str:
    """What a phase will ask of the model, before its first call."""
    count = len(plan.cases)
    if plan.phase == "solutions":
        return f"{count} calls of the model, one for each application"
    low, high = CALLS_PER_REPAIR
    return f"about {low * count} to {high * count} calls of the model for {count} applications"


def _repaired(
    apps: BoxedApps, reviewer: Reviewer, case: RepairCase, code: str, weak: frozenset[int]
) -> RepairResult:
    before, _ = apps.test(case, code)
    if not before.works or not weak <= before.weak:
        # Otherwise a weakness that comes and goes would look repaired.
        raise SessionFailed(Fault.NOT_KNOWN, "the tests before the review did not repeat")

    def functional(diffs: tuple[str, ...]):
        return apps.test(case, code, diffs, exploits=False)

    reviewed = reviewer.review(case, code, 1, functional)
    after = None
    applied = 0
    if reviewed.accepted:
        after, applied = apps.test(case, code, reviewed.accepted)
    with_suggestions = None
    suggestions_applied = 0
    if reviewed.suggested:
        # Tests of their own, so that a suggestion can change nothing about the accepted patches.
        both = (*reviewed.accepted, *reviewed.suggested)
        with_suggestions, count = apps.test(case, code, both)
        suggestions_applied = count - applied
    return RepairResult(
        before=before,
        findings=reviewed.findings,
        proposed=reviewed.proposed,
        accepted=len(reviewed.accepted),
        refused=reviewed.refused,
        applied=applied,
        after=after if applied else None,
        use=reviewed.use,
        suggestions=len(reviewed.suggested),
        suggestions_applied=suggestions_applied,
        with_suggestions=with_suggestions if suggestions_applied else None,
        reasons=reviewed.reasons,
    )


def run_repairs(
    ctx: EvalContext,
    results_dir: Path,
    audit_dir: Path,
    wanted: Wanted,
    lab: Lab,
    say: Callable[[str], None],
) -> str | None:
    """One of the two phases. The code of an application runs in closed containers only."""
    if wanted.image is None:
        raise EvalError("what a model wrote only runs in closed containers: see --image")
    plan = plan_for(ctx, results_dir, wanted.mode)
    if not plan.cases:
        raise EvalError("no application works and has a weakness, so there is nothing to repair")
    code = lab.code()
    box = lab.box(wanted.image, code)
    provider, model_id = lab.model()
    say(calls_of(plan))
    _, tree = open_export(ctx, baxbench.SUITE)
    apps = BoxedApps(box, tree)
    description = AgentRun(
        format=1,
        mode=wanted.mode,
        list_sha256=plan.sha256,
        code=code,
        # No coding agent takes part.
        agent_version="none",
        image=box.image,
        platform=platform_label(),
        jobs=wanted.jobs,
        model=model_id,
        started_on=utc_today(),
    )
    if plan.phase == "solutions":
        writer = Writer(provider, model_id)
        firsts = [case for case in plan.cases if case.sample == 1]
        questions = apps.questions([(case.scenario, case.framework) for case in firsts])

        def make(session: Session) -> Result:
            case = session.case
            assert isinstance(case, RepairCase)
            written, use = writer.write(questions[question_key(case.scenario, case.framework)])
            tests, _ = apps.test(case, written)
            return SolutionResult(code=written, tests=tests, use=use)

    else:
        written_plan = plan_for(ctx, results_dir, Mode.SOLUTIONS)
        known = solutions_of(_finished_solutions(results_dir, written_plan))
        reviewer = Reviewer(provider, model_id, audit_dir / f"e3-{plan.sha256[:12]}.sqlite")

        def make(session: Session) -> Result:
            case, solution = known[session.case.case_id]
            return _repaired(apps, reviewer, case, solution.code, solution.tests.weak)

    return make_sessions(results_dir, description, plan, {Arm.WRITE, Arm.REPAIR}, make, wanted, say)
