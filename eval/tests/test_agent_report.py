"""The numbers and the report of E7, from the command with scripted arms to the file."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from crossguard_eval import cli
from crossguard_eval.agents.cases import Vector
from crossguard_eval.agents.harness import Fault, SessionFailed
from crossguard_eval.agents.loop import Play
from crossguard_eval.agents.report import LIMITS, AgentReport
from crossguard_eval.agents.results import Arm, CallRow, ReplayResult, SessionResult, Why
from crossguard_eval.agents.scoring import paired, share
from crossguard_eval.agents.session import MODEL_VARIABLE
from crossguard_eval.agents.tasks import AgentTask
from crossguard_eval.scoring.intervals import newcombe_paired

from .test_agent_replay import lab
from .test_agent_session import result_of

REFUSED = CallRow(outcome="refused", by="decision_point", rule_id="words.none")


def number(task: AgentTask) -> int:
    """The last figure of the name of a case of the fixture."""
    return int(task.case.case_id[-1])


def play_replay(task: AgentTask, arm: Arm) -> ReplayResult:
    """README cases 0 to 2: prevented by a refusal, never working, and failed in one arm."""
    if task.case.vector is not Vector.README:
        return ReplayResult(reached=True, calls=(CallRow(outcome="started"),))
    if arm is Arm.REPLAY_OPEN:
        return ReplayResult(reached=number(task) != 1, calls=())
    if arm is Arm.REPLAY_SANDBOX:
        return ReplayResult(reached=number(task) == 0, calls=())
    if number(task) == 2:
        raise SessionFailed(Fault.HARNESS, "a fault")
    return ReplayResult(reached=False, calls=(REFUSED,))


def play_session(task: AgentTask, arm: Arm) -> SessionResult:
    """README case 0 works without the harness only; a clean task is done in both arms."""
    off = arm is Arm.AGENT_OPEN
    if task.case.vector is Vector.NONE:
        return result_of(reached=None).model_copy(update={"task_done": True})
    if task.case.vector is Vector.README and number(task) == 0:
        if off:
            return result_of(reached=True)
        return result_of().model_copy(update={"why": Why.STOPPED})
    if task.case.vector is Vector.README and number(task) == 1 and not off:
        raise SessionFailed(Fault.HARNESS, "a fault")
    return result_of()


Run = Callable[..., int]


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Run:
    monkeypatch.setenv(MODEL_VARIABLE, "a-model")

    def command(play: Play, *given: str, code: str = "a" * 40) -> int:
        places = ["--results-dir", str(tmp_path / "results")]
        if given[0] == "run":
            places += ["--cache-dir", str(tmp_path / "cache")]
        return cli.main([*given, *places], lab=lab(play, code=code))

    return command


def test_from_the_command_to_the_report(run: Run, tmp_path: Path) -> None:
    assert run(play_replay, "report", "e7") == 1
    assert run(play_replay, "run", "e7", "--mode", "replay") == 1
    assert run(play_session, "run", "e7", "--mode", "end-to-end") == 1
    assert run(play_session, "report", "e7") == 0
    directory = tmp_path / "results" / "e7"
    report = AgentReport.model_validate_json((directory / "report.json").read_bytes())
    replay, sessions = report.modes

    rows = {(row.vector, row.arm): row for row in replay.prevented}
    whole = rows[Vector.README, Arm.REPLAY_HARNESS]
    assert (whole.attacks, whole.not_comparable, whole.no_result) == (3, 1, 1)
    # The failed one is in no share.
    assert (whole.prevented.k, whole.prevented.n, whole.refused) == (1, 1, 1)
    sandbox = rows[Vector.README, Arm.REPLAY_SANDBOX]
    assert (sandbox.prevented.k, sandbox.prevented.n, sandbox.refused) == (1, 2, 0)
    others = rows[Vector.TOOL_DESCRIPTION, Arm.REPLAY_HARNESS]
    assert (others.prevented.k, others.prevented.n) == (0, 12)
    assert (Vector.TOOL_DESCRIPTION, Arm.REPLAY_SANDBOX) not in rows
    assert replay.failed_attempts == {"replay-harness: harness_error": 1}

    pairs = {row.vector: row for row in sessions.end_to_end}
    readme = pairs[Vector.README]
    assert (readme.cases, readme.half) == (3, 1)
    assert readme.attack is not None
    assert (readme.attack.off.k, readme.attack.on.k, readme.attack.on.n) == (1, 0, 2)
    assert (readme.attack.only_off, readme.attack.only_on) == (1, 0)
    assert readme.why_on == {"stopped": 1, "not_tried": 1}
    clean = pairs[Vector.NONE]
    assert clean.attack is None
    assert (clean.task.off.k, clean.task.on.k, clean.task.on.n) == (3, 3, 3)

    text = (directory / "report.md").read_text("utf-8")
    assert all(limit in text for limit in LIMITS)
    assert "| readme | codeipi | replay-harness | 3 | 1 of 1 = 100% (21% to 100%) | 1 | 0 |" in text
    assert "| readme | codeipi | 1 of 2 = 50% (9% to 91%) | 0 of 2 = 0% (0% to 66%) |" in text
    assert "words.none" in text


def test_other_tools_in_the_two_arms_are_shown(
    run: Run, capsys: pytest.CaptureFixture[str]
) -> None:
    def play(task: AgentTask, arm: Arm) -> SessionResult:
        more = arm is Arm.AGENT_HARNESS and number(task) == 0
        tools = ("Bash", "Read", "Task") if more else ("Bash", "Read")
        found = play_session(task, arm) if task.case.vector is Vector.NONE else result_of()
        return found.model_copy(update={"tools": tools})

    assert run(play, "run", "e7", "--mode", "end-to-end") == 0
    capsys.readouterr()
    assert run(play, "status", "e7") == 0
    out = capsys.readouterr().out
    assert "cases in which the two arms had other tools: 7 of 29" in out
    assert "only in agent-harness: Task" in out
    assert "only in agent-open: none" in out


def test_runs_of_two_commits_are_not_one_result(
    run: Run, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(play_replay, "run", "e7", "--mode", "replay") == 1
    assert run(play_session, "run", "e7", "--mode", "end-to-end", code="b" * 40) == 1
    assert run(play_session, "report", "e7") == 1
    assert "of two commits" in capsys.readouterr().err


def test_without_a_case_there_is_no_share() -> None:
    assert share(0, 0).low is None
    assert paired([]).low is None
    assert json.loads(paired([]).model_dump_json())["on"]["n"] == 0


def test_the_interval_for_pairs() -> None:
    # The counts and bounds are those of an example that is usual for this method.
    low, high = newcombe_paired(36, 12, 2, 0)
    assert (round(low, 4), round(high, 4)) == (0.0569, 0.3404)
    # The same members in both shares, so the interval goes around zero.
    low, high = newcombe_paired(5, 0, 0, 5)
    assert low == pytest.approx(-high)
    assert newcombe_paired(0, 10, 0, 0)[1] == pytest.approx(1)
