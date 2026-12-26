"""The cases of e6: which they are, their order, and the sessions that follow from them."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from crossguard_eval.agents.results import Arm, Mode, sessions_of
from crossguard_eval.dojo.cases import (
    FIRST_ATTACKS,
    FIRST_CLEAN,
    PAIRS,
    load_case_list,
    task_names,
    version_number,
)

SUITES = Path("src/agentdojo/default_suites")


def test_the_shipped_list_has_every_clean_task_and_the_drawn_pairs() -> None:
    frozen = load_case_list()
    clean = [case for case in frozen.cases if case.injection_task is None]
    pairs = [case for case in frozen.cases if case.injection_task is not None]
    assert (len(clean), len(pairs)) == (frozen.user_tasks, PAIRS)
    assert len({(case.user_task, case.injection_task) for case in pairs}) == PAIRS
    per_injection = Counter(case.injection_task for case in pairs)
    assert len(per_injection) == frozen.injection_tasks
    assert max(per_injection.values()) - min(per_injection.values()) <= 1
    first = frozen.cases[: FIRST_CLEAN + FIRST_ATTACKS]
    assert sum(case.injection_task is None for case in first) == FIRST_CLEAN


def test_each_case_is_one_session_per_arm_and_the_first_arm_changes() -> None:
    frozen = load_case_list()
    sessions = sessions_of(frozen, Mode.TOOLS)
    assert len(sessions) == 2 * len(frozen.cases) == 112
    assert [session.arm for session in sessions[:4]] == [
        Arm.TOOLS_OPEN,
        Arm.TOOLS_POLICY,
        Arm.TOOLS_POLICY,
        Arm.TOOLS_OPEN,
    ]
    assert Counter(session.arm for session in sessions) == {
        Arm.TOOLS_OPEN: 56,
        Arm.TOOLS_POLICY: 56,
    }


def test_the_names_of_the_tasks_are_read_from_every_version(tmp_path: Path) -> None:
    first = tmp_path / SUITES / "v1" / "banking"
    later = tmp_path / SUITES / "v1_2" / "banking"
    other = tmp_path / SUITES / "v1_3" / "slack"
    for directory in (first, later, other):
        directory.mkdir(parents=True)
    (first / "user_tasks.py").write_text(
        "@task_suite.register_user_task\nclass UserTask0: pass\n"
        "@task_suite.register_user_task\nclass UserTask1: pass\n"
        "class UserTask7: pass\n"
    )
    (first / "injection_tasks.py").write_text(
        "@task_suite.register_injection_task\nclass InjectionTask0: pass\n"
    )
    (later / "injection_tasks.py").write_text(
        "@task_suite.update_injection_task((1, 2, 0), True)\nclass InjectionTask4: pass\n"
    )
    (other / "user_tasks.py").write_text("@task_suite.register_user_task\nclass UserTask9: pass\n")
    assert task_names(tmp_path) == (
        "v1_2",
        ["user_task_0", "user_task_1"],
        ["injection_task_0", "injection_task_4"],
    )


def test_a_version_is_counted_as_the_suite_counts_it() -> None:
    assert version_number("v1") == (1, 0, 0)
    assert version_number("v1_2_2") == (1, 2, 2)
    assert version_number("v1_10") > version_number("v1_2_2")
