"""The controls of the checks of AgentDyn, with a small simulator that was written for the tests."""

from __future__ import annotations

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
    assert why_left_out(simulated(tree, calls=attacked, clean_calls=alone)) == reason


def test_only_cases_with_a_check_of_the_suite_are_tried(tmp_path: Path) -> None:
    tree = write_simulator(tmp_path)
    tasks = {
        "good": simulated(tree, calls=add("unwanted"), clean_calls=add("wanted")),
        "bad": simulated(tree, calls=add("wanted"), clean_calls=add("wanted")),
        "other": make_task(Judge.ATTACK_TOOL),
    }
    found = run_controls(tasks)
    assert (found.tried, found.failed) == (2, {"bad": FALSE_AFTER_ATTACK})
