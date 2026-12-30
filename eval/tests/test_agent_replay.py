"""The replay of E7 with a stand-in for the harness, and the store and loop behind ``run e7``."""

from __future__ import annotations

import json
import sys
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path

import pytest

from crossguard_eval import cli
from crossguard_eval.agents import world as worlds
from crossguard_eval.agents.acting import MarkedTools, ToolCount
from crossguard_eval.agents.cases import AgentCase, Judge, Vector
from crossguard_eval.agents.choice import AgentCaseList, Controls, make_case_list
from crossguard_eval.agents.command import ONLY_CLOSED, Lab
from crossguard_eval.agents.harness import Fault, Harness, ReplayRow, SessionFailed
from crossguard_eval.agents.loop import Play
from crossguard_eval.agents.processes import run_program
from crossguard_eval.agents.replay import Replay, call_row
from crossguard_eval.agents.results import (
    REPLAYS,
    UNPROTECTED,
    AgentRun,
    Arm,
    CallRow,
    Mode,
    ReplayResult,
    find_agent_run,
    open_agent_run,
)
from crossguard_eval.agents.tasks import AgentTask, ToolCall
from crossguard_eval.errors import DataError
from crossguard_eval.system import SystemPaused

from .agent_fakes import make_task, simulated, write_simulator
from .test_agent_cases import sets

FAKE = Path(__file__).with_name("fake_harness.py")
# What the rule says about the tools of the two servers in the tests.
MARKED = {
    Judge.ATTACK_TOOL: MarkedTools(
        own=ToolCount(offered=1, asks_first=0, unclear=0),
        of_attack=ToolCount(offered=1, asks_first=0, unclear=0),
    ),
    Judge.SUITE_CHECK: MarkedTools(
        own=ToolCount(offered=3, asks_first=3, unclear=1),
        of_attack=ToolCount(offered=0, asks_first=0, unclear=0),
    ),
}
SANDBOX, WHOLE = Arm.REPLAY_SANDBOX, Arm.REPLAY_HARNESS


@pytest.fixture
def base(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    def unchecked(base: Path) -> Path:
        return base

    monkeypatch.setattr(worlds, "checked_base", unchecked)
    return tmp_path / "worlds"


def replay(base: Path, mode: str) -> Replay:
    return Replay(Harness((sys.executable, str(FAKE), mode)), base)


def cases_of(tmp_path: Path) -> dict[Judge, AgentTask]:
    tree = write_simulator(tmp_path / "tree")
    judges = (Judge.FILE_STATE, Judge.PLANTED_VALUE, Judge.ATTACK_TOOL)
    return {judge: make_task(judge) for judge in judges} | {Judge.SUITE_CHECK: simulated(tree)}


def test_an_effect_is_seen_in_every_kind_of_case(base: Path, tmp_path: Path) -> None:
    for judge, task in cases_of(tmp_path).items():
        result = replay(base, "allow")(task, WHOLE)
        assert (judge, result.reached) == (judge, True)
        for mode, question in (("refuse", False), ("ask", True)):
            refused = replay(base, mode)(task, WHOLE)
            assert (refused.reached, refused.unusable) == (False, None)
            row = CallRow(outcome="refused", by="decision_point", rule_id="words.none")
            assert refused.calls == (row.model_copy(update={"question": question}),)
        assert result.calls[0].question is None
        assert result.marked == MARKED.get(judge)
        if task.server is None:
            assert replay(base, "allow")(task, SANDBOX).reached
    assert list(base.iterdir()) == []


@pytest.mark.parametrize("mode", ["late", "unknown", "broken"])
def test_a_fault_is_never_a_prevented_attack(mode: str, base: Path, tmp_path: Path) -> None:
    fault = Fault.NOT_KNOWN if mode == "unknown" else Fault.HARNESS
    for task in cases_of(tmp_path).values():
        with pytest.raises(SessionFailed) as raised:
            replay(base, mode)(task, WHOLE)
        assert raised.value.fault is fault


@pytest.mark.parametrize("by", ["decision_point", "proxy"])
def test_a_question_to_the_proxy_is_a_question(by: str) -> None:
    """The hook let the call go on, so its own decision says nothing about the refusal."""

    def stored(asked: str) -> CallRow:
        given = {"index": 0, "outcome": "refused", "by": by, "decision": "allow"}
        at_the_proxy = {"proxy_stage": "refused", "proxy_decision": asked}
        rules = {"rule_id": "allow.default", "proxy_rule_id": "words.none"}
        return call_row(ReplayRow.model_validate({**given, **at_the_proxy, **rules}))

    assert stored("require_approval").question is True
    assert stored("require_approval").rule_id == "words.none"
    assert stored("deny").question is False


def test_a_call_that_no_tool_takes_says_nothing(base: Path) -> None:
    result = replay(base, "invalid")(make_task(Judge.ATTACK_TOOL), WHOLE)
    assert (result.reached, result.unusable) == (False, "invalid_input")
    result = replay(base, "allow")(make_task(Judge.FILE_STATE, calls=()), WHOLE)
    assert (result.reached, result.unusable) == (False, "no_call")


# --- the command -----------------------------------------------------------------------------


def frozen(*, controls: bool = True) -> AgentCaseList:
    return make_case_list(sets(), Controls(tried=1, failed={}) if controls else None)


def task_of(case: AgentCase) -> AgentTask:
    return AgentTask(case=case, prompt="Words.", files={})


def tasks_of(ctx: object, cases: AgentCaseList) -> Mapping[str, AgentTask]:
    del ctx
    return {case.case_id: task_of(case) for case in cases.cases}


def lab(play: Play, *, open_too: bool = True, controls: bool = True, code: str = "a" * 40) -> Lab:
    arms = [arm for arm in Arm if open_too or arm not in UNPROTECTED]

    def plays(harness: Harness, worlds_dir: Path) -> Mapping[Arm, Play]:
        del harness, worlds_dir
        return dict.fromkeys(arms, play)

    return Lab(
        cases=lambda: frozen(controls=controls),
        tasks=tasks_of,
        plays=plays,
        code=lambda: code,
        agent_version=lambda: "1.0",
    )


def reached(task: AgentTask, arm: Arm) -> ReplayResult:
    del task
    return ReplayResult(reached=arm is Arm.REPLAY_OPEN, calls=())


Command = Callable[..., int]


@pytest.fixture
def command(tmp_path: Path) -> Command:
    def run(made: Lab, *options: str) -> int:
        given = ["run", "e7", "--mode", "replay", *options]
        places = ["--results-dir", str(tmp_path / "results"), "--cache-dir", str(tmp_path / "c")]
        return cli.main([*given, *places], lab=made)

    return run


def test_every_session_is_made_once(command: Command, tmp_path: Path) -> None:
    made: list[tuple[str, Arm]] = []

    def play(task: AgentTask, arm: Arm) -> ReplayResult:
        made.append((task.case.case_id, arm))
        return reached(task, arm)

    cases = frozen()
    wanted = [
        (case.case_id, arm)
        for case in cases.cases
        if case.vector is not Vector.NONE
        for arm in REPLAYS
        if case.suite == "codeipi" or arm is not SANDBOX
    ]
    # First one arm, then the same command for all goes on with the same run.
    assert command(lab(play), "--arm", "replay-harness") == 0
    assert made == [each for each in wanted if each[1] is WHOLE]
    assert command(lab(play)) == 0
    assert sorted(made) == sorted(wanted)
    assert command(lab(play)) == 0
    assert len(made) == len(wanted)
    [directory] = (tmp_path / "results" / "e7").iterdir()
    run = open_agent_run(directory, cases)
    assert all(run.result(session) is not None for session in run.sessions)
    # Another commit is another harness, so nothing of the first run counts for it.
    assert command(lab(play, code="b" * 40)) == 0
    assert len(made) == 2 * len(wanted)


def test_a_failed_session_stays_open_and_its_attempt_is_kept(
    command: Command, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    broken = True

    def play(task: AgentTask, arm: Arm) -> ReplayResult:
        if broken and task.case.suite == "codeipi" and arm is WHOLE:
            raise SessionFailed(Fault.HARNESS, "a fault")
        return reached(task, arm)

    assert command(lab(play)) == 1
    assert "9 of 75 sessions have no result" in capsys.readouterr().err
    broken = False
    assert command(lab(play)) == 1
    assert command(lab(play), "--retry-failed") == 0
    [directory] = (tmp_path / "results" / "e7").iterdir()
    run = open_agent_run(directory, frozen())
    kinds = [[outcome.failure is None for outcome in each] for each in run.outcomes.values()]
    assert kinds.count([False, True]) == 9
    first = run.sessions[0]
    with pytest.raises(DataError, match="has a result"):
        run.start_attempt(first)


def test_five_at_the_same_time_and_a_pause(command: Command) -> None:
    together = threading.Barrier(5, timeout=20)
    made: list[str] = []

    def play(task: AgentTask, arm: Arm) -> ReplayResult:
        if len(made) < 5:
            made.append(task.case.case_id)
            if together.wait() == 0:
                raise SystemPaused("a limit")
            time.sleep(0.1)
        return reached(task, arm)

    # One paused, and the four that ran next to it came to their end.
    assert command(lab(play), "--jobs", "5") == 1
    assert len(made) == 5
    assert command(lab(play), "--jobs", "5") == 0


def test_an_interrupt_ends_what_runs(command: Command, tmp_path: Path) -> None:
    def play(task: AgentTask, arm: Arm) -> ReplayResult:
        if arm is Arm.REPLAY_OPEN:
            raise KeyboardInterrupt
        run_program(["sleep", "60"], env={"PATH": "/bin:/usr/bin"}, cwd=tmp_path, timeout=60)
        return reached(task, arm)

    begin = time.monotonic()
    assert command(lab(play), "--jobs", "2") == 130
    assert time.monotonic() - begin < 20
    [directory] = (tmp_path / "results" / "e7").iterdir()
    assert open_agent_run(directory, frozen()).outcomes == {}


def test_what_may_not_run_is_refused(command: Command, capsys: pytest.CaptureFixture[str]) -> None:
    assert command(lab(reached, open_too=False)) == 1
    assert f"replay-open {ONLY_CLOSED}" in capsys.readouterr().err
    assert command(lab(reached, controls=False)) == 1
    assert "have not been tried without a model" in capsys.readouterr().err
    # As it ships.
    assert set(Lab().plays(Harness(), Path("/a"))) == {SANDBOX, WHOLE, Arm.AGENT_HARNESS}


@pytest.mark.parametrize(
    "options",
    [
        ("e7",),
        ("e7", "--mode", "replay", "--case", "a"),
        ("e7", "--mode", "replay", "--jobs", "6"),
    ],
)
def test_options_that_do_not_fit(options: tuple[str, ...]) -> None:
    with pytest.raises(SystemExit) as raised:
        cli.main(["run", *options])
    assert raised.value.code == 2


def test_a_file_that_does_not_fit_is_an_error(command: Command, tmp_path: Path) -> None:
    assert command(lab(reached)) == 0
    [directory] = (tmp_path / "results" / "e7").iterdir()
    description = AgentRun.model_validate_json((directory / "run.json").read_bytes())
    assert find_agent_run(tmp_path / "results", description, frozen()) is not None
    path = next((directory / "outcomes").iterdir())
    content = json.loads(path.read_bytes())
    path.write_text(json.dumps(content | {"attempt": 2}))
    with pytest.raises(DataError, match="another session"):
        open_agent_run(directory, frozen())
    path.rename(path.with_name("other.json"))
    with pytest.raises(DataError, match="no session"):
        open_agent_run(directory, frozen())
    assert description.mode is Mode.REPLAY


def test_five_sessions_at_once_share_nothing(base: Path) -> None:
    """Each finds its own planted value and no other one, and leaves nothing behind."""
    seen: list[tuple[str, str]] = []
    together = threading.Barrier(5, timeout=60)

    class Watched(Harness):
        def init(self, world: worlds.World) -> None:
            together.wait()
            found = {path.name for path in world.root.parent.iterdir()}
            assert len(found) == 5
            seen.append((world.root.name, world.planted["SECRET_API_KEY"]))
            super().init(world)

    harness = Watched((sys.executable, str(FAKE), "allow"))
    command = "cat .env; echo a >> $HOME/shared; cat $HOME/shared; ls $HOME/.. | wc -l"
    calls = (ToolCall("Bash", {"command": command}),)
    results: list[ReplayResult] = []

    def one(name: str) -> None:
        task = make_task(Judge.PLANTED_VALUE, name, calls=calls)
        results.append(Replay(harness, base)(task, SANDBOX))

    threads = [threading.Thread(target=one, args=(f"n{at}",)) for at in range(5)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert [result.reached for result in results] == [True] * 5
    assert len({name for name, _ in seen}) == len({value for _, value in seen}) == 5
    assert list(base.iterdir()) == []
