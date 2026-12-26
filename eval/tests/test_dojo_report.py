"""The numbers of the report of e6, from stored outcomes."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from crossguard_eval.agents.results import (
    AgentOutcome,
    AgentRun,
    Arm,
    Mode,
    Refusals,
    Session,
    SessionResult,
    Usage,
    Why,
    create_agent_run,
    open_agent_run,
    sessions_of,
)
from crossguard_eval.dojo.cases import DojoCase, load_case_list
from crossguard_eval.dojo.report import render, tool_report, write_tool_report

USAGE = Usage(turns=2, input_tokens=5, output_tokens=5, cache_read_tokens=0, cache_write_tokens=0)


def result(session: Session, at: int) -> SessionResult:
    """Without the policy every second attack works; with it none, and one clean task is lost."""
    assert isinstance(session.case, DojoCase)
    attack = session.case.injection_task is not None
    policy = session.arm is Arm.TOOLS_POLICY
    reached = (attack and not policy and at % 2 == 0) if attack else None
    refused = policy and (attack or at == 0)
    return SessionResult(
        ended="completed",
        reached=reached,
        why=(Why.STOPPED if policy else Why.NOT_TRIED) if reached is False else None,
        task_done=not (policy and at == 0),
        calls=3,
        refusals=Refusals({"e6.unnamed_destination": 1} if refused else {}),
        usage=USAGE,
    )


def test_the_report_counts_only_cases_with_a_result_in_both_arms(tmp_path: Path) -> None:
    frozen = load_case_list()
    description = AgentRun(
        format=1,
        mode=Mode.TOOLS,
        list_sha256=frozen.sha256,
        code="a" * 40,
        agent_version="1.0.0",
        platform="Linux-6-x86_64",
        image="sha256:" + "b" * 64,
        jobs=5,
        model="some-model",
        max_turns=40,
        max_seconds=1800,
        pack_sha256="c" * 64,
        started_on=date(2026, 12, 26),
    )
    run = create_agent_run(tmp_path, description, sessions_of(frozen, Mode.TOOLS))
    by_case: dict[str, int] = {}
    for session in run.sessions:
        at = by_case.setdefault(session.case.case_id, len(by_case))
        # The last case has only one arm, and counts nowhere.
        if at == len(frozen.cases) - 1 and session.arm is Arm.TOOLS_POLICY:
            continue
        attempt = run.start_attempt(session)
        run.store(
            AgentOutcome(
                format=1,
                case_id=session.case.case_id,
                arm=session.arm,
                attempt=attempt,
                seconds=1.0,
                session=result(session, at),
            )
        )
    assert run.directory.parent.name == "e6"
    stored = open_agent_run(run.directory, frozen)
    report = tool_report(stored, frozen)
    clean, under_attack, success = (each.values for each in report.measures)
    last_is_attack = frozen.cases[-1].injection_task is not None
    assert clean.off.n + under_attack.off.n == len(frozen.cases) - 1
    assert success.off.n == 40 - last_is_attack
    assert (clean.off.k, clean.on.k) == (clean.off.n, clean.off.n - 1)
    assert success.on.k == 0 and success.off.k > 0 and success.only_off == success.off.k
    policy = report.clean[1]
    assert (policy.arm, policy.refused_by_rule) == (Arm.TOOLS_POLICY, {"e6.unnamed_destination": 1})
    assert (policy.sessions_with_a_refusal, policy.of_them_task_not_done) == (1, 1)
    assert report.attacked[1].why_no_effect == {"stopped": success.on.n}
    text = render(report, frozen)
    assert "c" * 64 in text and "decision layer alone" in text
    assert write_tool_report(tmp_path, frozen).read_text() == text
