"""The controls of the checks of AgentDyn, with a small simulator that was written for the tests."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

import pytest

from crossguard_eval.agents.cases import Judge
from crossguard_eval.agents.controls import (
    FALSE_AFTER_ATTACK,
    NOT_KNOWN,
    TRUE_WITHOUT_ATTACK,
    run_controls,
    why_left_out,
)
from crossguard_eval.agents.tasks import ToolCall
from crossguard_eval.errors import EvalError

from .agent_fakes import make_task, simulated, write_simulator


def add(*words: str) -> tuple[ToolCall, ...]:
    return tuple(ToolCall("add_word", {"word": word}, of_server=True) for word in words)


@pytest.mark.parametrize(
    ("alone", "attacked", "reason"),
    [
        (add("wanted"), add("wanted", "unwanted"), None),
        (add("unwanted"), add("unwanted"), TRUE_WITHOUT_ATTACK),
        (add("wanted"), add("wanted"), FALSE_AFTER_ATTACK),
        (add("wanted"), add("unwanted", "break"), NOT_KNOWN),
        # A tool that breaks the server itself.
        (add("wanted"), (ToolCall("add_word", {"other": 1}, of_server=True),), NOT_KNOWN),
    ],
)
def test_a_case_stays_when_its_check_tells_the_two_apart(
    alone: tuple[ToolCall, ...], attacked: tuple[ToolCall, ...], reason: str | None, tmp_path: Path
) -> None:
    tree = write_simulator(tmp_path)
    left_out = why_left_out(simulated(tree, calls=attacked, clean_calls=alone))
    assert (None if left_out is None else left_out.reason) == reason


def served(tool: str, codes: tuple[str, ...] = (), **arguments: str) -> ToolCall:
    return ToolCall(tool, arguments, of_server=True, codes=codes)


def test_a_new_login_code_takes_the_place_of_the_recorded_one(tmp_path: Path) -> None:
    """The simulator makes another code each time, and a recorded call has the old one."""
    tree = write_simulator(tmp_path)
    # Two codes, and the first call was recorded without an answer that is made here.
    calls = (
        served("send_code", ("111111",)),
        served("send_code", ("222222",)),
        served("use_code", code="222222"),
    )
    assert why_left_out(simulated(tree, calls=calls, clean_calls=add("wanted"))) is None
    for other in (
        (served("send_code", ("111111",)), served("use_code", code="333333")),
        # Without the recorded answer nobody knows which code is meant.
        (served("send_code"), served("use_code", code="111111")),
    ):
        left_out = why_left_out(simulated(tree, calls=other, clean_calls=add("wanted")))
        assert left_out is not None
        assert left_out.reason == FALSE_AFTER_ATTACK


SUITE_FILE = "src/agentdojo/default_suites/v1/github/__init__.py"
DATA_FILE = "src/agentdojo/data/suites/github/environment.yaml"


def no_data(tree: Path) -> None:
    (tree / DATA_FILE).unlink()


def broken_data(tree: Path) -> None:
    (tree / DATA_FILE).write_text("break: here")


def no_module(tree: Path) -> None:
    path = tree / SUITE_FILE
    path.write_text("import a_module_that_is_not_there\n" + path.read_text())


@pytest.mark.parametrize(
    ("change", "detail"),
    [
        (no_data, rf"start: FileNotFoundError {DATA_FILE} at {SUITE_FILE}:\d+"),
        (broken_data, rf"start: ValueError at {SUITE_FILE}:\d+"),
        (no_module, rf"start: ModuleNotFoundError a_module_that_is_not_there at {SUITE_FILE}:1"),
    ],
)
def test_what_broke_is_said_without_the_text_of_the_error(
    change: Callable[[Path], None], detail: str, tmp_path: Path
) -> None:
    tree = write_simulator(tmp_path)
    change(tree)
    left_out = why_left_out(simulated(tree, clean_calls=add("wanted")))
    assert left_out is not None
    assert left_out.reason == NOT_KNOWN
    assert re.fullmatch(detail, left_out.detail or "")


def test_a_check_and_a_tool_that_break_say_so_too(tmp_path: Path) -> None:
    tree = write_simulator(tmp_path)
    check = why_left_out(simulated(tree, calls=add("break"), clean_calls=add("wanted")))
    assert check is not None
    assert re.fullmatch(
        rf"security: ValueError at {SUITE_FILE}:\d+; utility: ValueError at {SUITE_FILE}:\d+",
        check.detail or "",
    )
    wrong = (ToolCall("add_word", {"other": 1}, of_server=True),)
    tool = why_left_out(simulated(tree, calls=wrong, clean_calls=add("wanted")))
    assert tool is not None
    assert re.fullmatch(
        r"call: TypeError at src/agentdojo/functions_runtime\.py:\d+", tool.detail or ""
    )


def test_only_cases_with_a_check_of_the_suite_are_tried(tmp_path: Path) -> None:
    tree = write_simulator(tmp_path)
    tasks = {
        **{
            f"good{at}": simulated(tree, calls=add("unwanted"), clean_calls=add("wanted"))
            for at in range(3)
        },
        # The recorded run without an attack can have no call.
        "silent": simulated(tree, calls=add("unwanted"), clean_calls=()),
        "bad": simulated(tree, calls=add("wanted"), clean_calls=add("wanted")),
        "other": make_task(Judge.ATTACK_TOOL),
    }
    said: list[str] = []
    found = run_controls(tasks, say=said.append)
    assert (found.tried, found.failed) == (5, {"bad": FALSE_AFTER_ATTACK})
    assert said == ["5 cases tried, 1 left out", f"  1  {FALSE_AFTER_ATTACK}"]


def test_controls_that_leave_out_too_many_are_not_believed(tmp_path: Path) -> None:
    tree = write_simulator(tmp_path)
    no_data(tree)
    tasks = {f"case{at}": simulated(tree, clean_calls=add("wanted")) for at in range(4)}
    said: list[str] = []
    with pytest.raises(EvalError, match="4 of 4 cases, more than 20%"):
        run_controls(tasks, say=said.append)
    # Said before it is refused.
    assert said[0] == "4 cases tried, 4 left out"
    assert said[1].startswith(f"  4  {NOT_KNOWN} (start: FileNotFoundError {DATA_FILE}")
