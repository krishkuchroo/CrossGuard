"""How far a run of E7 is, what it has used, and when it is stopped for too many failures."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Final

from .choice import FIRST_PAIRS
from .results import (
    AgentOutcome,
    CaseList,
    Mode,
    Session,
    StoredAgentRun,
    directory_of,
    newest_agent_run,
)

# Fixed before any run. The share is looked at from this many cases on.
MAX_UNUSABLE_SHARE: Final = 0.2
MIN_CASES: Final = FIRST_PAIRS
# After the first pairs there is an estimate for the rest.
FIRST_SESSIONS: Final = 2 * FIRST_PAIRS
# The modes whose sessions use a model, so that there is something to estimate.
WITH_AN_AGENT: Final = frozenset({Mode.END_TO_END, Mode.TOOLS})


def _by_case(run: StoredAgentRun) -> dict[str, list[Session]]:
    cases: dict[str, list[Session]] = {}
    for session in run.sessions:
        cases.setdefault(session.case.case_id, []).append(session)
    return cases


def unusable_cases(run: StoredAgentRun) -> tuple[int, int]:
    """How many cases have a session whose last attempt failed, and how many have any outcome."""
    lasts = [[run.last(session) for session in of] for of in _by_case(run).values()]
    begun = [[last for last in each if last is not None] for each in lasts if any(each)]
    failed = sum(any(last.failure is not None for last in each) for each in begun)
    return failed, len(begun)


def too_many_unusable(run: StoredAgentRun) -> bool:
    failed, begun = unusable_cases(run)
    return begun >= MIN_CASES and failed / begun > MAX_UNUSABLE_SHARE


def _results(run: StoredAgentRun, sessions: Iterable[Session]) -> list[AgentOutcome]:
    return [found for each in sessions if (found := run.result(each)) is not None]


def _tokens(outcomes: Iterable[AgentOutcome]) -> tuple[int, int]:
    """Tokens that went in, those of the cache included, and tokens that came out."""
    outcomes = list(outcomes)
    usages = [outcome.session.usage for outcome in outcomes if outcome.session is not None]
    uses = [each.use for outcome in outcomes if (each := outcome.solution or outcome.repair)]
    given = sum(
        each.input_tokens + each.cache_read_tokens + each.cache_write_tokens for each in usages
    )
    given += sum(each.input_tokens or 0 for each in uses)
    made = sum(each.output_tokens for each in usages) + sum(
        each.output_tokens or 0 for each in uses
    )
    return given, made


def _spent(seconds: float, given: float, made: float) -> str:
    return (
        f"{seconds / 3600:.1f} h of sessions, {given / 1e6:.2f} M tokens in, {made / 1e6:.2f} M out"
    )


def _tools_of_the_arms(results: Iterable[AgentOutcome]) -> list[str]:
    """Whether the agent had the same tools without and with the harness, case by case."""
    of_case: dict[str, dict[str, frozenset[str]]] = {}
    for each in results:
        if each.session is not None and each.session.tools:
            of_case.setdefault(each.case_id, {})[each.arm.value] = frozenset(each.session.tools)
    pairs = [arms for arms in of_case.values() if len(arms) == 2]
    if not pairs:
        return []
    other = [arms for arms in pairs if len(set(arms.values())) > 1]
    lines = [f"cases in which the two arms had other tools: {len(other)} of {len(pairs)}"]
    for arm in sorted(other[0]) if other else ():
        elsewhere = {name for each, names in other[0].items() if each != arm for name in names}
        only = ", ".join(sorted(other[0][arm] - elsewhere)) or "none"
        lines.append(f"  the first of them, only in {arm}: {only}")
    return lines


def progress_lines(run: StoredAgentRun) -> list[str]:
    results = _results(run, run.sessions)
    failed, begun = unusable_cases(run)
    attempts = sum(run.attempts.values())
    given, made = _tokens(results)
    seconds = sum(each.seconds for each in results)
    lines = [
        f"{run.directory.parent.name}/{run.directory.name}: {len(results)} of {len(run.sessions)} "
        f"sessions have a result, {attempts} attempts",
        f"cases without a usable result: {failed} of {begun} "
        f"(stops above {MAX_UNUSABLE_SHARE:.0%} from {MIN_CASES} cases on)",
        # A failed session does not tell its tokens, so they are missing here.
        f"used by those with a result: {_spent(seconds, given, made)}",
    ]
    lines += _tools_of_the_arms(results)
    left = len(run.sessions) - len(results)
    if run.description.mode in WITH_AN_AGENT and left and first_done(run):
        share = left / len(results)
        hours = seconds * share / run.description.jobs / 3600
        rest = _spent(seconds * share, given * share, made * share)
        lines.append(
            f"estimate for the other {left}: {rest}, "
            f"about {hours:.1f} h with {run.description.jobs} at once and without a pause"
        )
    return lines


def first_done(run: StoredAgentRun) -> bool:
    """Whether every one of the first sessions has an outcome."""
    first = run.sessions[:FIRST_SESSIONS]
    return bool(_results(run, first)) and all(run.last(session) is not None for session in first)


def newest_progress(results_dir: Path, mode: Mode, frozen: CaseList) -> list[str]:
    run = newest_agent_run(results_dir, mode, frozen)
    if run is None:
        return [f"there is no run of {directory_of(mode)} in the mode {mode.value}"]
    return progress_lines(run)
