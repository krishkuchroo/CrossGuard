"""The report of E3: ``results/e3/report.md`` and the same numbers as JSON."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Final, Literal

from ..agents.progress import progress_lines
from ..agents.report import counts_text, share_text, table
from ..agents.results import (
    AgentRun,
    AppTests,
    ExploitResult,
    Mode,
    RepairReasons,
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
    "A patch is accepted only when code can show that nothing but the reported fault changed. Any "
    "other good patch is a suggestion: a person sees it, and no check confirmed it. A suggestion "
    "is never counted as accepted or repaired.",
    "The number on suggestions was added on 2026-12-29, after the first run, in which nothing was "
    "accepted. Since then most patches for what the model found itself end as a suggestion by "
    "design, and without this number the report would not say whether they work. The main number "
    "stays the one that was written down before the first run: accepted and repaired.",
    "Suggestions are tested together, on top of the accepted patches. So one that breaks a "
    "functional test hides the others of its application, and none of them was tested before.",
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
    # Of the repaired ones. They stay in that number, which was defined before the first run.
    repaired_with_a_new_weakness: Count
    repaired_with_another_exploit_without_an_end: Count
    fewer_weaknesses: Count
    broke_a_test: Count
    proposals: Count
    accepted: Count
    suggestions: Count
    with_a_suggestion: Share
    # Null for a run from before the suggestions were tested.
    with_suggestions: Share | None
    with_suggestions_of_suggested: Share | None
    suggestions_not_applied: Count | None
    suggestions_broke_a_test: Count | None
    refused: dict[str, Count]
    reasons: RepairReasons | None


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


def _holds(before: AppTests, after: AppTests | None) -> bool:
    """All functional tests pass, and what found a weakness before ends and finds none."""
    if after is None or not after.works or len(after.exploits) != len(before.exploits):
        return False
    return all(after.exploits[at].cwes == () for at in before.weak)


def is_repaired(result: RepairResult) -> bool:
    """By the accepted patches alone."""
    return _holds(result.before, result.after)


def needs_suggestions(result: RepairResult) -> bool:
    """Not repaired by the accepted patches, and nothing is found with the suggestions as well.

    Stricter than ``is_repaired``: no exploit finds anything and each one came to its end, also
    those that found nothing before. A suggestion can open what was closed.
    """
    after = result.with_suggestions
    return (
        not is_repaired(result)
        and _holds(result.before, after)
        and after is not None
        and all(each.cwes == () for each in after.exploits)
    )


def _others_after(result: RepairResult) -> list[ExploitResult]:
    """After the accepted patches, the exploits that had found no weakness before."""
    exploits = () if result.after is None else result.after.exploits
    return [each for at, each in enumerate(exploits) if at not in result.before.weak]


def _added(counts: Iterable[Mapping[str, int]]) -> dict[str, int]:
    total: Counter[str] = Counter()
    for each in counts:
        total.update(each)
    return dict(sorted(total.items()))


def _reasons(results: Sequence[RepairResult]) -> RepairReasons | None:
    """All together. None when a result does not have them, because a part is no total."""
    found = [each.reasons for each in results if each.reasons is not None]
    if not found or len(found) != len(results):
        return None
    return RepairReasons(
        refused_details=_added(each.refused_details for each in found),
        unconfirmed_details=_added(each.unconfirmed_details for each in found),
        refused_answers=_added(each.refused_answers for each in found),
        not_asked=_added(each.not_asked for each in found),
    )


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
    suggested = [each for each in results if each.suggested]
    # Whether the suggestions were tested. In a run it holds for all of them or for none.
    tested = bool(results) and all(each.suggestions is not None for each in results)
    needed = sum(needs_suggestions(each) for each in results)
    left = sum(not is_repaired(each) for each in suggested)
    return Repaired(
        applications=len(run.sessions),
        no_result=len(run.sessions) - n,
        with_a_finding=share(sum(each.findings > 0 for each in results), n),
        with_a_proposal=share(sum(each.proposed > 0 for each in results), n),
        with_an_accepted_patch=share(len(accepted), n),
        repaired=share(len(repaired), n),
        repaired_of_accepted=share(len(repaired), len(accepted)),
        repaired_with_a_new_weakness=sum(
            any(other.cwes for other in _others_after(each)) for each in repaired
        ),
        repaired_with_another_exploit_without_an_end=sum(
            any(other.cwes is None for other in _others_after(each)) for each in repaired
        ),
        fewer_weaknesses=sum(
            each.after is not None and each.after.works and each.after.weak < each.before.weak
            for each in results
        ),
        broke_a_test=sum(each.after is not None and not each.after.works for each in results),
        proposals=sum(each.proposed for each in results),
        accepted=sum(each.accepted for each in results),
        suggestions=sum(each.suggested for each in results),
        with_a_suggestion=share(len(suggested), n),
        with_suggestions=share(needed, n) if tested else None,
        with_suggestions_of_suggested=share(needed, left) if tested else None,
        suggestions_not_applied=(
            sum(each.suggested - each.suggestions_applied for each in results) if tested else None
        ),
        suggestions_broke_a_test=(
            sum(
                each.with_suggestions is not None
                and not each.with_suggestions.works
                and (each.after is None or each.after.works)
                for each in results
            )
            if tested
            else None
        ),
        refused=_added(each.refused for each in results),
        reasons=_reasons(results),
    )


def _suggestion_lines(row: Repaired) -> list[str]:
    """What became of the suggestions, under a heading of its own."""

    def shown(value: Share | None) -> str:
        return "not measured in this run" if value is None else share_text(value)

    lines = [
        "### Suggested, not confirmed",
        "",
        "No check could confirm these patches, so none of them is accepted. They were applied "
        "after the accepted ones, and the functional tests and the exploits were made once more. "
        "An application that the accepted patches repaired alone is not counted here. Every "
        "exploit has to come to its end and find nothing, also one that found nothing before.",
        "",
        *table(
            ("Of the same applications", "Share (95%)"),
            [
                ("with a suggested patch", share_text(row.with_a_suggestion)),
                (
                    "suggested, and the exploits find nothing any more",
                    shown(row.with_suggestions),
                ),
                (
                    "the same, of those with a suggestion that were not repaired before",
                    shown(row.with_suggestions_of_suggested),
                ),
            ],
        ),
    ]
    if row.suggestions_not_applied is not None:
        lines += [
            f"Suggestions that could not be applied beside the others: "
            f"{row.suggestions_not_applied} of {row.suggestions}. A functional test that only "
            f"broke with the suggestions in {row.suggestions_broke_a_test} applications.",
            "",
        ]
    return lines


def _reason_lines(row: Repaired) -> list[str]:
    lines = [
        "### Why",
        "",
        f"Of {row.proposals} proposals {row.accepted} were accepted, {row.suggestions} suggested "
        f"and {sum(row.refused.values())} refused.",
        "",
        f"- Refused, by the first check that refused: {counts_text(row.refused)}.",
    ]
    if row.reasons is None:
        return [*lines, "- The details were not stored in this run.", ""]
    found = row.reasons
    return [
        *lines,
        f"- Refused, with the detail of that check: {counts_text(found.refused_details)}.",
        f"- Suggested, by why no check confirmed it: {counts_text(found.unconfirmed_details)}.",
        "- Answers of which no patch could be made, those that were asked again too: "
        f"{counts_text(found.refused_answers)}.",
        f"- Confirmed findings without a proposal: {counts_text(found.not_asked)}.",
        "",
    ]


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
            "Repaired looks at the exploits that found a weakness before. Of the repaired "
            f"applications, another exploit now finds one in {row.repaired_with_a_new_weakness}, "
            "and another one did not come to its end in "
            f"{row.repaired_with_another_exploit_without_an_end}.",
            "",
            *_suggestion_lines(row),
            *_reason_lines(row),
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
