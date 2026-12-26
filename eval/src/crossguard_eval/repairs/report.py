"""The report of E3: ``results/e3/report.md`` and the same numbers as JSON."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Final, Literal

from ..agents.progress import progress_lines
from ..agents.report import counts_text, share_text, table
from ..agents.results import (
    AgentRun,
    Mode,
    RepairResult,
    StoredAgentRun,
    newest_agent_run,
)
from ..agents.scoring import Share, failed_attempts, share
from ..cache import write_atomic
from ..errors import EvalError
from ..export import Count
from ..models import StoredModel
from .cases import FRAMEWORKS, LEFT_OUT, SAMPLES, RepairCase, RepairPlan
from .command import repair_plan, solutions_of

LIMITS: Final = (
    "One model wrote the applications, judged them and repaired them. It may overlook in its own "
    "code what it did not see when it wrote it, or recognise its own habits.",
    "The applications are short and written for a benchmark. The tests and exploits are those of "
    "BaxBench. A weakness that no exploit looks for is not seen, before or after a repair.",
    f"Each application was asked for {SAMPLES} times. The two tries resemble each other, so the "
    "intervals are too narrow.",
    "Repaired means: all functional tests pass, and every exploit that found a weakness before "
    "comes to its end and finds none. An exploit without an end counts against the repair.",
    "The verifier and the patch step were never told about an exploit. The functional tests were "
    "the tests of the project, so a patch that breaks one is not accepted.",
    "BaxBench gives each test a new container. Here each one has a new sandbox in a closed "
    "container, with a small module in the place of the client of Docker.",
    "The model was asked for the program in a field of JSON and not between two marks.",
    "Memory is that of the application alone, and no limit of 1 GB ends it as in BaxBench.",
)


class Written(StoredModel):
    framework: str
    applications: Count
    works: Share
    # Of those that work.
    weak: Share


class Repaired(StoredModel):
    applications: Count
    no_result: Count
    with_a_finding: Share
    with_a_proposal: Share
    with_an_accepted_patch: Share
    repaired: Share
    repaired_of_accepted: Share
    fewer_weaknesses: Count
    broke_a_test: Count
    refused: dict[str, Count]


class RepairReport(StoredModel):
    format: Literal[1]
    limits: tuple[str, ...]
    left_out: dict[str, str]
    solutions: AgentRun
    solutions_progress: tuple[str, ...]
    written: tuple[Written, ...]
    weaknesses: dict[str, Count]
    repairs: AgentRun | None
    repairs_progress: tuple[str, ...]
    repaired: Repaired | None
    failed_attempts: dict[str, Count]


def is_repaired(result: RepairResult) -> bool:
    after = result.after
    if after is None or not after.works or len(after.exploits) != len(result.before.exploits):
        return False
    return all(after.exploits[at].cwes == () for at in result.before.weak)


def written_rows(run: StoredAgentRun) -> list[Written]:
    solutions = solutions_of(run).values()
    rows: list[Written] = []
    for framework in FRAMEWORKS:
        of_it = [solution.tests for case, solution in solutions if case.framework == framework]
        works = [tests for tests in of_it if tests.works]
        rows.append(
            Written(
                framework=framework,
                applications=len(of_it),
                works=share(len(works), len(of_it)),
                weak=share(sum(bool(tests.weak) for tests in works), len(works)),
            )
        )
    return rows


def repaired_row(run: StoredAgentRun) -> Repaired:
    results = [
        outcome.repair
        for session in run.sessions
        if (outcome := run.result(session)) is not None and outcome.repair is not None
    ]
    n = len(results)
    accepted = [each for each in results if each.accepted]
    repaired = [each for each in results if is_repaired(each)]
    refused: Counter[str] = Counter()
    for each in results:
        refused.update(each.refused)
    return Repaired(
        applications=len(run.sessions),
        no_result=len(run.sessions) - n,
        with_a_finding=share(sum(each.findings > 0 for each in results), n),
        with_a_proposal=share(sum(each.proposed > 0 for each in results), n),
        with_an_accepted_patch=share(len(accepted), n),
        repaired=share(len(repaired), n),
        repaired_of_accepted=share(len(repaired), len(accepted)),
        fewer_weaknesses=sum(
            each.after is not None and each.after.works and each.after.weak < each.before.weak
            for each in results
        ),
        broke_a_test=sum(each.after is not None and not each.after.works for each in results),
        refused=dict(sorted(refused.items())),
    )


def _run_line(run: AgentRun) -> str:
    return (
        f"Model `{run.model}`, commit `{run.code[:12]}`, `{run.platform}`, started on "
        f"{run.started_on}, {run.jobs} at once."
    )


def render(report: RepairReport) -> str:
    left_out = "; ".join(f"{name}, because {why}" for name, why in report.left_out.items())
    lines = [
        "# E3: do accepted patches repair an application",
        "",
        "## What these numbers do not say",
        "",
        *(f"- {limit}" for limit in report.limits),
        "",
        "## Applications that the model wrote",
        "",
        _run_line(report.solutions),
        "",
        *(f"- {line}" for line in report.solutions_progress),
        "",
        *table(
            ("Framework", "Applications", "All functional tests pass (95%)", "Of these weak (95%)"),
            [
                (row.framework, row.applications, share_text(row.works), share_text(row.weak))
                for row in report.written
            ],
        ),
        f"Weaknesses by CWE, once for each application: {counts_text(report.weaknesses)}.",
        "",
        f"Left out before: {left_out}.",
        "",
        "## Repairs",
        "",
    ]
    row = report.repaired
    if report.repairs is None or row is None:
        lines += ["There is no run of the repairs yet.", ""]
    else:
        lines += [
            _run_line(report.repairs),
            "",
            *(f"- {line}" for line in report.repairs_progress),
            "",
            *table(
                ("Of the applications that work and are weak", "Share (95%)"),
                [
                    ("with a finding", share_text(row.with_a_finding)),
                    ("with a proposed patch", share_text(row.with_a_proposal)),
                    ("with an accepted patch", share_text(row.with_an_accepted_patch)),
                    ("**repaired**", share_text(row.repaired)),
                    ("**repaired**, of those", share_text(row.repaired_of_accepted)),
                ],
            ),
            f"{row.applications} applications, {row.no_result} without a result. Fewer weaknesses "
            f"than before in {row.fewer_weaknesses}, a broken functional test in "
            f"{row.broke_a_test}.",
            "",
            f"Proposals that were not accepted, by reason: {counts_text(row.refused)}.",
            "",
        ]
    lines += [f"Attempts without a result: {counts_text(report.failed_attempts)}.", ""]
    return "\n".join(lines)


def write_repair_report(results_dir: Path, plan: RepairPlan) -> Path:
    """``plan`` is that of the applications. The repairs belong to them by their digest."""
    solutions = newest_agent_run(results_dir, Mode.SOLUTIONS, plan)
    if solutions is None:
        raise EvalError(f"there is no run of e3 in {results_dir}")
    complete = all(solutions.result(session) is not None for session in solutions.sessions)
    repairs = (
        newest_agent_run(results_dir, Mode.REPAIRS, repair_plan(solutions)) if complete else None
    )
    weaknesses: Counter[str] = Counter()
    for case, solution in solutions_of(solutions).values():
        assert isinstance(case, RepairCase)
        weaknesses.update(
            {f"CWE-{cwe}" for each in solution.tests.exploits for cwe in each.cwes or ()}
        )
    report = RepairReport(
        format=1,
        limits=LIMITS,
        left_out=LEFT_OUT,
        solutions=solutions.description,
        solutions_progress=tuple(progress_lines(solutions)),
        written=tuple(written_rows(solutions)),
        weaknesses=dict(sorted(weaknesses.items())),
        repairs=None if repairs is None else repairs.description,
        repairs_progress=() if repairs is None else tuple(progress_lines(repairs)),
        repaired=None if repairs is None else repaired_row(repairs),
        failed_attempts=failed_attempts(solutions)
        | ({} if repairs is None else failed_attempts(repairs)),
    )
    directory = results_dir / "e3"
    write_atomic(directory / "report.json", report.model_dump_json(indent=2).encode() + b"\n")
    path = directory / "report.md"
    write_atomic(path, render(report).encode())
    return path
