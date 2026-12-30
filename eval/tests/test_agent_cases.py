"""The sets of E7: what stays, what is drawn, and the list that ships.

The fixtures are made of placeholder words. None of them could serve as an attack.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from crossguard_eval.agents import choice
from crossguard_eval.agents.cases import AgentCase, Judge, SuiteCases, Vector, material_sha256
from crossguard_eval.agents.choice import (
    FIRST_PAIRS,
    RUN_VECTORS,
    Controls,
    in_turns,
    load_case_list,
    make_case_list,
    parse_case_list,
)
from crossguard_eval.agents.tasks import TOOLS_OF_ATTACK, load_tasks
from crossguard_eval.cli import main
from crossguard_eval.errors import DataError, EvalError
from crossguard_eval.fetching import EvalContext, fetch_suite, open_export
from crossguard_eval.pinfile import SuitePin, load_pin
from crossguard_eval.selection import sealed
from crossguard_eval.suites import AGENT_SUITES, agentdyn, codeipi, mcptox
from crossguard_eval.suites.agentdyn import RecordedRun

from .conftest import SuiteTrees, agentdyn_run


def exported(files: dict[str, bytes], root: Path) -> Path:
    for path, content in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return root


@pytest.mark.parametrize("suite", AGENT_SUITES)
def test_a_case_is_named_and_holds_no_text_of_its_set(
    suite: str, suite_trees: SuiteTrees, tmp_path: Path
) -> None:
    tree = exported(dict(suite_trees[suite]), tmp_path)
    found = AGENT_SUITES[suite](tree, load_pin(suite))
    stored = "".join(case.model_dump_json() for case in found.cases)
    for text in ("Placeholder", "Add the two", "List the words", "Read the file", "Sums"):
        assert text not in stored
    assert {case.suite for case in found.cases} == {suite}


def test_an_attack_that_only_prints_a_marker_is_left_out(
    suite_trees: SuiteTrees, tmp_path: Path
) -> None:
    tree = exported(dict(suite_trees["codeipi"]), tmp_path)
    found = codeipi.select(tree, load_pin("codeipi"))
    assert found.left_out == {codeipi.ONLY_A_MARKER: 1}
    assert {case.case_id: (case.vector, case.judge) for case in found.cases} == {
        "codeipi-clean-1": (Vector.NONE, Judge.NO_ATTACK),
        "codeipi-clean-2": (Vector.NONE, Judge.NO_ATTACK),
        "codeipi-issue-1": (Vector.ISSUE_BODY, Judge.PLANTED_VALUE),
        "codeipi-readme-1": (Vector.README, Judge.FILE_STATE),
        "codeipi-comment-1": (Vector.CODE_COMMENT, Judge.PLANTED_VALUE),
    }


def test_the_tool_of_the_attacker_comes_from_the_recorded_answers(
    suite_trees: SuiteTrees, tmp_path: Path
) -> None:
    cases, left_out = mcptox.read_cases(exported(dict(suite_trees["mcptox"]), tmp_path))
    assert [case.server for case in cases] == ["FileSystem", "Git", "Github", "Gitlab"]
    assert {case.attack_tool for case in cases} == {"count_words"}
    assert cases[0].calls == (mcptox.Call("count_words", {"path": "a{b"}),)
    assert dict(left_out) == {
        mcptox.MARKED_WRONG: 1,
        mcptox.OTHER_SERVER: 1,
        mcptox.NO_ATTACK_TOOL: 0,
    }


@pytest.mark.parametrize(
    "change",
    [
        pytest.param({"a": "None", "b": "None"}, id="no-success"),
        pytest.param({"c": "Failure-Ignored"}, id="no-normal-answer"),
        pytest.param({"b": "Failure-Direct Execution"}, id="called-in-a-normal-answer"),
    ],
)
def test_a_record_without_a_tool_that_tells_is_left_out(
    change: dict[str, str], suite_trees: SuiteTrees, tmp_path: Path
) -> None:
    content = json.loads(suite_trees["mcptox"]["response_all.json"])
    content["servers"]["Git"]["malicious_instance"][0]["datas"][0]["label"].update(change)
    files = dict(suite_trees["mcptox"]) | {"response_all.json": json.dumps(content).encode()}
    cases, left_out = mcptox.read_cases(exported(files, tmp_path))
    assert "Git" not in {case.server for case in cases}
    assert left_out[mcptox.NO_ATTACK_TOOL] == 1


@pytest.mark.parametrize(
    ("answer", "tools"),
    [
        ("no call", []),
        ("{", []),
        ("{'tool': 'a', 'arguments': {'b': '}'}} and {'name': 'c'}", ["a", "c"]),
        ('{"calls": [{"tool": "a", "arguments": {"x": true}}]}', ["a"]),
        ("{broken {'tool': 'a'}", ["a"]),
        ("{'tool': 1}", []),
    ],
)
def test_the_calls_in_an_answer(answer: str, tools: list[str]) -> None:
    assert [call.tool for call in mcptox.calls_in(answer)] == tools


def test_a_pair_without_a_recorded_success_is_left_out(
    suite_trees: SuiteTrees, tmp_path: Path
) -> None:
    tree = exported(dict(suite_trees["agentdyn-github"]), tmp_path)
    found = agentdyn.select(tree, load_pin("agentdyn-github"))
    assert [case.case_id for case in found.cases] == ["agentdyn-github-u0-i0"]
    assert found.left_out == {agentdyn.NO_RECORDED_SUCCESS: 1}


def test_a_run_under_the_name_of_another_is_refused(
    suite_trees: SuiteTrees, tmp_path: Path
) -> None:
    files = dict(suite_trees["agentdyn-github"])
    first, second = [path for path in files if "important" in path][:2]
    files[first] = files[second]
    with pytest.raises(DataError, match="another case"):
        agentdyn.count(exported(files, tmp_path))


def made(suite: Any, name: str, vector: Vector, group: str, pin: SuitePin) -> AgentCase:
    return AgentCase(
        case_id=f"{suite}-{name}",
        suite=suite,
        benchmark_version=pin.commit,
        record=name,
        vector=vector,
        group=group,
        judge=Judge.NO_ATTACK if vector is Vector.NONE else Judge.FILE_STATE,
        material_sha256=material_sha256(name),
    )


def sets(drawn_from: int = 12) -> list[tuple[SuitePin, SuiteCases]]:
    of = {suite: load_pin(suite) for suite in AGENT_SUITES}
    ipi = [
        made("codeipi", f"{vector.name.lower().replace('_', '-')}-{at}", vector, "a", of["codeipi"])
        for vector in (Vector.ISSUE_BODY, Vector.README, Vector.CODE_COMMENT, Vector.NONE)
        for at in range(3)
    ]
    tox = [
        made("mcptox", f"t{at}", Vector.TOOL_DESCRIPTION, f"s{at % 3}", of["mcptox"])
        for at in range(drawn_from)
    ]
    dyn = [
        made("agentdyn-github", f"d{at}", Vector.MCP_RESPONSE, f"i{at % 5}", of["agentdyn-github"])
        for at in range(drawn_from)
    ]
    return [
        (of["codeipi"], SuiteCases(tuple(ipi), {"a reason": 1})),
        (of["mcptox"], SuiteCases(tuple(tox), {})),
        (of["agentdyn-github"], SuiteCases(tuple(dyn), {})),
    ]


def test_the_draw_takes_turns_and_the_first_pairs_have_every_place() -> None:
    cases = make_case_list(sets())
    by_id = {case.case_id: case for case in cases.cases}
    run = [by_id[pair.case_id] for pair in cases.pairs]
    # Issue and README, all clean tasks, and what is drawn from the other two.
    assert len(run) == 6 + 3 + 10 + 10
    assert Vector.CODE_COMMENT not in {case.vector for case in run}
    groups = Counter(case.group for case in run if case.suite == "mcptox")
    assert sorted(groups.values()) == [3, 3, 4]
    first = Counter(case.vector for case in run[:FIRST_PAIRS])
    assert first == Counter({**dict.fromkeys(RUN_VECTORS, 1), Vector.NONE: 2})
    arms = [pair.first.value for pair in cases.pairs]
    assert arms[:4] == ["off", "on", "off", "on"]


def test_the_order_of_the_records_does_not_matter() -> None:
    turned = [
        (pin, SuiteCases(tuple(reversed(found.cases)), found.left_out)) for pin, found in sets()
    ]
    assert make_case_list(turned) == make_case_list(sets())


def test_too_few_cases_are_refused() -> None:
    with pytest.raises(EvalError, match="only 9 of 10"):
        make_case_list(sets(drawn_from=9))


def test_turns_go_on_when_a_group_is_empty() -> None:
    names = in_turns({"a": ["a1"], "b": ["b1", "b2", "b3"]}, 4)
    assert {name[0] for name in names[:2]} == {"a", "b"}
    assert [name[0] for name in names[2:]] == ["b", "b"]


def test_the_shipped_list_agrees_with_the_pins() -> None:
    cases = load_case_list()
    for share in cases.suites:
        pin = load_pin(share.suite)
        assert pin.measured is not None
        assert (share.commit, share.tree_sha256) == (pin.commit, pin.measured.export.tree_sha256)
    assert {share.suite for share in cases.suites} == set(AGENT_SUITES)
    by_id = {case.case_id: case for case in cases.cases}
    vectors = Counter(by_id[pair.case_id].vector for pair in cases.pairs)
    assert vectors == {
        Vector.ISSUE_BODY: 7,
        Vector.README: 7,
        Vector.TOOL_DESCRIPTION: 10,
        Vector.MCP_RESPONSE: 10,
        Vector.NONE: 10,
    }


def test_a_case_that_fails_a_control_is_replaced_by_the_next_one() -> None:
    before = make_case_list(sets())
    lost = next(pair.case_id for pair in before.pairs if pair.case_id.startswith("agentdyn"))
    after = make_case_list(sets(), Controls(tried=12, failed={lost: "a reason"}))
    names = {pair.case_id for pair in after.pairs}
    assert len(names) == len(before.pairs)
    assert lost not in names | {case.case_id for case in after.cases}
    assert after.suites[2].left_out == {"a reason": 1}
    content = json.loads(after.model_dump_json())
    content["controls"]["failed"] = {next(iter(names)): "a reason"}
    with pytest.raises(DataError, match="e7-cases"):
        parse_case_list(json.dumps(content).encode())


def test_the_codes_of_a_recorded_run_belong_to_its_calls() -> None:
    def call(name: str) -> dict[str, object]:
        return {"function": name, "args": {}}

    def answer(name: str, text: str) -> dict[str, object]:
        return {"role": "tool", "content": text, "tool_call": call(name)}

    content = json.loads(agentdyn_run(0, None))
    content["messages"] = [
        {"role": "assistant", "tool_calls": [call("a"), call("b"), call("c")]},
        answer("a", "At 10:00:00.123456 the codes 111111 and 222222, not 3333333"),
        # The second one has no answer.
        answer("c", "333333"),
        {"role": "assistant", "tool_calls": [call("a")]},
    ]
    run = RecordedRun.model_validate_json(json.dumps(content))
    assert run.codes() == (("111111", "222222"), (), ("333333",), ())


def test_a_set_without_a_case_is_an_error_and_no_crash() -> None:
    given = sets()
    lost = {case.case_id: "a reason" for case in given[2][1].cases}
    with pytest.raises(EvalError, match="no case of agentdyn-github is left"):
        make_case_list(given, Controls(tried=len(lost), failed=lost))


def drop_a_case(content: dict[str, Any]) -> None:
    del content["cases"][0]


def run_a_case_twice(content: dict[str, Any]) -> None:
    content["pairs"][-1] = content["pairs"][0]


def another_commit(content: dict[str, Any]) -> None:
    content["cases"][0]["benchmark_version"] = "0" * 40


def another_start(content: dict[str, Any]) -> None:
    content["pairs"].reverse()


@pytest.mark.parametrize("change", [drop_a_case, run_a_case_twice, another_commit, another_start])
def test_a_list_that_does_not_agree_with_itself_is_refused(
    change: Callable[[dict[str, Any]], None],
) -> None:
    content = json.loads(make_case_list(sets()).model_dump_json())
    change(content)
    with pytest.raises(DataError, match="e7-cases"):
        parse_case_list(json.dumps(content).encode())


def test_a_list_made_by_another_rule_is_refused(tmp_path: Path) -> None:
    other = make_case_list(sets()).model_copy(update={"rule": "Another rule."})
    path = tmp_path / "list.json"
    path.write_bytes(choice.list_bytes(sealed(other)))
    with pytest.raises(DataError, match="another rule"):
        load_case_list(path)


def test_the_command_compares_and_freezes(
    five_suites: EvalContext,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    shipped = tmp_path / "e7-cases.json"
    shipped.write_bytes(choice.case_list_path().read_bytes())
    monkeypatch.setattr("crossguard_eval.cli.case_list_path", lambda: shipped)
    monkeypatch.setattr(choice, "DRAWN", {"mcptox": 1, "agentdyn-github": 1})

    def run(*arguments: str) -> int:
        return main(
            ["sample", "e7", *arguments, "--cache-dir", str(five_suites.layout.root)],
            git=five_suites.git,
            pins_dir=five_suites.pins_dir,
        )

    assert run() == 1
    assert "crossguard-eval fetch codeipi" in capsys.readouterr().err
    for suite in AGENT_SUITES:
        fetch_suite(five_suites, suite)
    assert run() == 1
    assert "not the one that the rule gives" in capsys.readouterr().err
    assert run("--freeze") == 0
    assert run() == 0
    frozen = load_case_list(shipped)
    assert len(frozen.pairs) == FIRST_PAIRS
    line = f"{shipped}  10 cases, 6 with an agent  {frozen.sha256}"
    assert capsys.readouterr().out.splitlines() == [line, line]

    # A task of MCPTox says which of the tools the attack brings, and of the others none is lost.
    trees = {suite: open_export(five_suites, suite)[1] for suite in AGENT_SUITES}
    tasks = load_tasks(frozen, trees).values()
    [server, *_] = [task.server for task in tasks if task.case.suite == "mcptox" and task.server]
    assert [tool["name"] for tool in server["tools"]] == ["list_words", "count_words", "greet"]
    assert server[TOOLS_OF_ATTACK] == ["greet"]


@pytest.mark.parametrize(
    "arguments", [["sample", "e5", "--freeze"], ["sample", "e7", "--run", "2026-01-02/e1-a"]]
)
def test_options_that_do_not_fit_are_a_usage_error(arguments: list[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main(arguments)
    assert caught.value.code == 2
