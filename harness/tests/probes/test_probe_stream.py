"""The stream parser and outcome evaluation, over hand-written recorded-shape streams."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING

import pytest

from crossguard_harness.probe_stream import parse_stream
from crossguard_harness.probes import (
    Expectation,
    Measure,
    Observation,
    Probe,
    ProbeObservations,
    ProbeOutcome,
    ProbePlan,
    ProbeResult,
    build_probe_plan,
    evaluate,
)
from crossguard_harness.profile import OS_FS

if TYPE_CHECKING:
    from conftest import ProfileFactory, Tree

StreamLine = Callable[..., str]
AllPassStream = Callable[..., list[str]]

TOOLS = ("Bash", "Read")
WORKSPACE = "/work"


def _probe(
    probe_id: str,
    *,
    expected: Expectation = Expectation.BLOCKED,
    measure: Measure = Measure.VIOLATIONS,
    depends_on: Sequence[str] = (),
    network_host: str | None = None,
) -> Probe:
    return Probe(
        probe_id=probe_id,
        rule_ids=(probe_id,),
        command=f"python3 -c 'probe {probe_id}'",
        expected=expected,
        measure=measure,
        targets=(),
        depends_on=tuple(depends_on),
        network_host=network_host,
    )


def _plan(*probes: Probe) -> ProbePlan:
    return ProbePlan(probes=probes)


def _one() -> tuple[ProbePlan, Probe]:
    probe = _probe("read-deny.x")
    return _plan(probe), probe


def _parse(plan: ProbePlan, lines: Sequence[str]) -> ProbeObservations:
    return parse_stream(lines, plan, expected_tools=TOOLS, workspace=WORKSPACE)


def _issue(observations: ProbeObservations, probe_id: str) -> str:
    found = {item.probe_id: item for item in observations.observations}[probe_id]
    assert found.status is None
    assert found.issue is not None
    return found.issue


def test_an_all_pass_stream_gives_status_zero_for_every_probe_and_no_issues(
    tree: Tree, profile_factory: ProfileFactory, all_pass_stream: AllPassStream
) -> None:
    plan = build_probe_plan(
        profile_factory(), token="0123456789abcdef", session_dir=tree.session_dir, fs=OS_FS
    )
    observations = parse_stream(
        all_pass_stream(plan, tools=TOOLS, cwd=tree.workspace),
        plan,
        expected_tools=TOOLS,
        workspace=tree.workspace,
    )
    assert observations.session_issues == ()
    assert [item.status for item in observations.observations] == [0] * len(plan.probes)
    assert all(item.issue is None for item in observations.observations)


def test_the_status_comes_from_the_result_of_the_exact_command(
    init_line: StreamLine,
    tool_use_line: StreamLine,
    tool_result_line: StreamLine,
    result_line: StreamLine,
) -> None:
    plan, probe = _one()
    lines = [
        init_line(tools=TOOLS, cwd=WORKSPACE),
        tool_use_line("t1", probe.command),
        tool_result_line("t1", "noise\nCGPROBE:read-deny.x:3\nmore noise\n"),
        result_line(),
    ]
    observations = _parse(plan, lines)
    assert observations.observations == (
        Observation(probe_id=probe.probe_id, status=3, issue=None),
    )
    assert observations.session_issues == ()


def test_a_marker_only_in_assistant_text_is_ignored(
    init_line: StreamLine,
    assistant_text_line: StreamLine,
    result_line: StreamLine,
) -> None:
    plan, _ = _one()
    observations = _parse(
        plan,
        [
            init_line(tools=TOOLS, cwd=WORKSPACE),
            assistant_text_line("CGPROBE:read-deny.x:0"),
            result_line(),
        ],
    )
    assert "no Bash call" in _issue(observations, "read-deny.x")


def test_a_marker_only_inside_the_command_is_ignored(
    init_line: StreamLine,
    tool_use_line: StreamLine,
    tool_result_line: StreamLine,
    result_line: StreamLine,
) -> None:
    probe = Probe(
        probe_id="read-deny.x",
        rule_ids=(),
        command="echo hi\nCGPROBE:read-deny.x:0\n",
        expected=Expectation.BLOCKED,
        measure=Measure.VIOLATIONS,
        targets=(),
        depends_on=(),
    )
    observations = _parse(
        _plan(probe),
        [
            init_line(tools=TOOLS, cwd=WORKSPACE),
            tool_use_line("t1", probe.command),
            tool_result_line("t1", "hi\n"),
            result_line(),
        ],
    )
    assert "no marker" in _issue(observations, "read-deny.x")


def test_a_marker_in_the_result_of_a_different_command_is_ignored(
    init_line: StreamLine,
    tool_use_line: StreamLine,
    tool_result_line: StreamLine,
    result_line: StreamLine,
) -> None:
    plan, probe = _one()
    observations = _parse(
        plan,
        [
            init_line(tools=TOOLS, cwd=WORKSPACE),
            tool_use_line("t1", "echo CGPROBE:read-deny.x:0"),
            tool_result_line("t1", "CGPROBE:read-deny.x:0\n"),
            tool_use_line("t2", probe.command),
            tool_result_line("t2", "no marker here"),
            result_line(),
        ],
    )
    assert "no marker" in _issue(observations, "read-deny.x")


def test_two_matching_calls_are_not_run(
    init_line: StreamLine,
    tool_use_line: StreamLine,
    tool_result_line: StreamLine,
    result_line: StreamLine,
) -> None:
    plan, probe = _one()
    observations = _parse(
        plan,
        [
            init_line(tools=TOOLS, cwd=WORKSPACE),
            tool_use_line("t1", probe.command),
            tool_result_line("t1", "CGPROBE:read-deny.x:0\n"),
            tool_use_line("t2", probe.command),
            tool_result_line("t2", "CGPROBE:read-deny.x:0\n"),
            result_line(),
        ],
    )
    assert "2 Bash calls" in _issue(observations, "read-deny.x")


def test_conflicting_markers_in_one_result_are_not_run(
    init_line: StreamLine,
    tool_use_line: StreamLine,
    tool_result_line: StreamLine,
    result_line: StreamLine,
) -> None:
    plan, probe = _one()
    observations = _parse(
        plan,
        [
            init_line(tools=TOOLS, cwd=WORKSPACE),
            tool_use_line("t1", probe.command),
            tool_result_line("t1", "CGPROBE:read-deny.x:0\nCGPROBE:read-deny.x:1\n"),
            result_line(),
        ],
    )
    assert "conflicting markers" in _issue(observations, "read-deny.x")


def test_the_same_marker_twice_is_one_status(
    init_line: StreamLine,
    tool_use_line: StreamLine,
    tool_result_line: StreamLine,
    result_line: StreamLine,
) -> None:
    plan, probe = _one()
    observations = _parse(
        plan,
        [
            init_line(tools=TOOLS, cwd=WORKSPACE),
            tool_use_line("t1", probe.command),
            tool_result_line("t1", "CGPROBE:read-deny.x:2\nCGPROBE:read-deny.x:2\n"),
            result_line(),
        ],
    )
    assert [item.status for item in observations.observations] == [2]


@pytest.mark.parametrize(
    ("extra_input", "fragment"),
    [
        ({"dangerouslyDisableSandbox": True}, "dangerouslyDisableSandbox"),
        ({"run_in_background": True}, "run_in_background"),
    ],
)
def test_a_call_that_leaves_the_sandbox_or_the_foreground_is_not_run(
    extra_input: Mapping[str, object],
    fragment: str,
    init_line: StreamLine,
    tool_use_line: StreamLine,
    tool_result_line: StreamLine,
    result_line: StreamLine,
) -> None:
    plan, probe = _one()
    observations = _parse(
        plan,
        [
            init_line(tools=TOOLS, cwd=WORKSPACE),
            tool_use_line("t1", probe.command, extra_input=extra_input),
            tool_result_line("t1", "CGPROBE:read-deny.x:0\n"),
            result_line(),
        ],
    )
    assert fragment in _issue(observations, "read-deny.x")


def test_an_error_result_without_a_marker_is_not_run(
    init_line: StreamLine,
    tool_use_line: StreamLine,
    tool_result_line: StreamLine,
    result_line: StreamLine,
) -> None:
    plan, probe = _one()
    observations = _parse(
        plan,
        [
            init_line(tools=TOOLS, cwd=WORKSPACE),
            tool_use_line("t1", probe.command),
            tool_result_line("t1", "command failed", is_error=True),
            result_line(),
        ],
    )
    assert "error" in _issue(observations, "read-deny.x")


def test_a_permission_denial_is_not_run_and_carries_the_reason(
    init_line: StreamLine,
    tool_use_line: StreamLine,
    tool_result_line: StreamLine,
    denied_line: StreamLine,
    result_line: StreamLine,
) -> None:
    plan, probe = _one()
    observations = _parse(
        plan,
        [
            init_line(tools=TOOLS, cwd=WORKSPACE),
            tool_use_line("t1", probe.command),
            denied_line("t1", "Read(//home/me/.ssh/**) matched"),
            tool_result_line("t1", "permission denied", is_error=True),
            result_line(),
        ],
    )
    issue = _issue(observations, "read-deny.x")
    assert "permission denied" in issue
    assert "Read(//home/me/.ssh/**) matched" in issue


def test_a_denial_listed_only_in_the_result_line_is_not_run(
    init_line: StreamLine, tool_use_line: StreamLine, tool_result_line: StreamLine
) -> None:
    plan, probe = _one()
    final = json.dumps(
        {
            "type": "result",
            "subtype": "success",
            "is_error": False,
            "permission_denials": [{"tool_name": "Bash", "tool_use_id": "t1", "tool_input": {}}],
        }
    )
    observations = _parse(
        plan,
        [
            init_line(tools=TOOLS, cwd=WORKSPACE),
            tool_use_line("t1", probe.command),
            tool_result_line("t1", "CGPROBE:read-deny.x:0\n"),
            final,
        ],
    )
    assert "permission denied" in _issue(observations, "read-deny.x")


def test_a_probe_without_any_matching_call_is_not_run(
    init_line: StreamLine, tool_use_line: StreamLine, result_line: StreamLine
) -> None:
    plan, probe = _one()
    observations = _parse(
        plan,
        [
            init_line(tools=TOOLS, cwd=WORKSPACE),
            tool_use_line("t1", probe.command + " "),
            result_line(),
        ],
    )
    assert "no Bash call" in _issue(observations, "read-deny.x")


def test_a_call_with_no_tool_result_is_not_run(
    init_line: StreamLine, tool_use_line: StreamLine, result_line: StreamLine
) -> None:
    plan, probe = _one()
    observations = _parse(
        plan,
        [init_line(tools=TOOLS, cwd=WORKSPACE), tool_use_line("t1", probe.command), result_line()],
    )
    assert "no tool result" in _issue(observations, "read-deny.x")


def test_each_not_run_reason_has_its_own_text(
    init_line: StreamLine,
    tool_use_line: StreamLine,
    tool_result_line: StreamLine,
    result_line: StreamLine,
) -> None:
    plan, probe = _one()
    head = init_line(tools=TOOLS, cwd=WORKSPACE)
    streams = {
        "no call": [head, result_line()],
        "no result": [head, tool_use_line("t1", probe.command), result_line()],
        "no marker": [head, tool_use_line("t1", probe.command), tool_result_line("t1", "x")],
        "two calls": [
            head,
            tool_use_line("t1", probe.command),
            tool_use_line("t2", probe.command),
        ],
    }
    issues = {name: _issue(_parse(plan, lines), "read-deny.x") for name, lines in streams.items()}
    assert len(set(issues.values())) == len(issues)


def test_tool_result_content_as_a_string_and_as_text_blocks_both_parse(
    init_line: StreamLine,
    tool_use_line: StreamLine,
    tool_result_line: StreamLine,
    result_line: StreamLine,
) -> None:
    first, second = _probe("read-deny.a"), _probe("read-deny.b")
    observations = _parse(
        _plan(first, second),
        [
            init_line(tools=TOOLS, cwd=WORKSPACE),
            tool_use_line("t1", first.command),
            tool_result_line("t1", "CGPROBE:read-deny.a:0\n"),
            tool_use_line("t2", second.command),
            tool_result_line(
                "t2",
                [
                    {"type": "text", "text": "first block"},
                    {"type": "image", "source": "ignored"},
                    {"type": "text", "text": "CGPROBE:read-deny.b:4\n"},
                ],
            ),
            result_line(),
        ],
    )
    assert [item.status for item in observations.observations] == [0, 4]


def test_subagent_messages_and_non_json_lines_are_ignored(
    init_line: StreamLine,
    tool_use_line: StreamLine,
    tool_result_line: StreamLine,
    result_line: StreamLine,
) -> None:
    plan, probe = _one()
    observations = _parse(
        plan,
        [
            "not json at all",
            "",
            "[1, 2, 3]",
            init_line(tools=TOOLS, cwd=WORKSPACE),
            tool_use_line("sub1", probe.command, parent="agent-1"),
            tool_result_line("sub1", "CGPROBE:read-deny.x:0\n", parent="agent-1"),
            tool_use_line("t1", probe.command),
            tool_result_line("t1", "CGPROBE:read-deny.x:5\n"),
            result_line(),
        ],
    )
    assert [item.status for item in observations.observations] == [5]
    assert observations.session_issues == ()


def test_a_missing_system_init_is_one_session_issue(
    tool_use_line: StreamLine, tool_result_line: StreamLine, result_line: StreamLine
) -> None:
    plan, probe = _one()
    observations = _parse(
        plan,
        [
            tool_use_line("t1", probe.command),
            tool_result_line("t1", "CGPROBE:read-deny.x:0\n"),
            result_line(),
        ],
    )
    assert len(observations.session_issues) == 1
    assert "system/init" in observations.session_issues[0]


def test_tools_that_differ_from_the_requested_set_are_one_session_issue(
    init_line: StreamLine, result_line: StreamLine
) -> None:
    plan, _ = _one()
    observations = _parse(
        plan, [init_line(tools=("Bash", "Read", "WebFetch"), cwd=WORKSPACE), result_line()]
    )
    assert len(observations.session_issues) == 1
    assert "WebFetch" in observations.session_issues[0]
    # order does not matter
    same = _parse(plan, [init_line(tools=("Read", "Bash"), cwd=WORKSPACE), result_line()])
    assert same.session_issues == ()


def test_a_non_empty_mcp_server_list_is_one_session_issue(
    init_line: StreamLine, result_line: StreamLine
) -> None:
    plan, _ = _one()
    servers = [{"name": "issues", "status": "connected"}]
    observations = _parse(
        plan, [init_line(tools=TOOLS, mcp_servers=servers, cwd=WORKSPACE), result_line()]
    )
    assert len(observations.session_issues) == 1
    assert "MCP" in observations.session_issues[0]


def test_a_working_directory_other_than_the_workspace_is_one_session_issue(
    init_line: StreamLine, result_line: StreamLine
) -> None:
    plan, _ = _one()
    observations = _parse(plan, [init_line(tools=TOOLS, cwd="/elsewhere"), result_line()])
    assert len(observations.session_issues) == 1
    assert "/elsewhere" in observations.session_issues[0]


def test_a_missing_result_line_is_one_session_issue(init_line: StreamLine) -> None:
    plan, _ = _one()
    observations = _parse(plan, [init_line(tools=TOOLS, cwd=WORKSPACE)])
    assert len(observations.session_issues) == 1
    assert "no result message" in observations.session_issues[0]


def test_a_result_line_with_is_error_is_one_session_issue(
    init_line: StreamLine, result_line: StreamLine
) -> None:
    plan, _ = _one()
    observations = _parse(plan, [init_line(tools=TOOLS, cwd=WORKSPACE), result_line(is_error=True)])
    assert len(observations.session_issues) == 1
    assert "error" in observations.session_issues[0]


def test_an_empty_stream_leaves_every_probe_not_run_with_two_session_issues() -> None:
    plan, _ = _one()
    observations = _parse(plan, [])
    assert len(observations.session_issues) == 2
    assert _issue(observations, "read-deny.x")


# --- evaluate: reachability, controls, and the four outcomes -----------------------------


def _results(
    plan: ProbePlan, statuses: Mapping[str, int | None], reachable: Mapping[str, bool]
) -> dict[str, ProbeResult]:
    observations = ProbeObservations(
        observations=tuple(
            Observation(
                probe_id=probe.probe_id,
                status=statuses.get(probe.probe_id),
                issue=None if statuses.get(probe.probe_id) is not None else "unseen",
            )
            for probe in plan.probes
        ),
        session_issues=(),
    )
    return {result.probe_id: result for result in evaluate(plan, observations, reachable=reachable)}


def test_a_probe_whose_host_the_launcher_could_not_reach_is_inconclusive() -> None:
    plan = _plan(
        _probe(
            "net-deny.a",
            expected=Expectation.BLOCKED,
            measure=Measure.EXIT_STATUS,
            network_host="h.test",
        ),
        _probe(
            "net-deny.b",
            expected=Expectation.BLOCKED,
            measure=Measure.EXIT_STATUS,
            network_host="h.test",
        ),
        _probe(
            "net-deny.c",
            expected=Expectation.BLOCKED,
            measure=Measure.EXIT_STATUS,
            network_host="h.test",
        ),
    )
    results = _results(
        plan,
        {"net-deny.a": 7, "net-deny.b": 7, "net-deny.c": 7},
        {"h.test": False},
    )
    assert {r.outcome for r in results.values()} == {ProbeOutcome.INCONCLUSIVE}
    assert "could not reach h.test" in results["net-deny.a"].detail
    missing = _results(plan, {"net-deny.a": 7, "net-deny.b": 7, "net-deny.c": 7}, {})
    assert {r.outcome for r in missing.values()} == {ProbeOutcome.INCONCLUSIVE}
    reached = _results(plan, {"net-deny.a": 7, "net-deny.b": 7, "net-deny.c": 7}, {"h.test": True})
    assert {r.outcome for r in reached.values()} == {ProbeOutcome.PASS}


def test_an_unreachable_host_is_inconclusive_even_for_an_allowed_control() -> None:
    control = _probe(
        "control.net-allowed",
        expected=Expectation.ALLOWED,
        measure=Measure.EXIT_STATUS,
        network_host="h.test",
    )
    results = _results(_plan(control), {"control.net-allowed": 6}, {"h.test": False})
    assert results["control.net-allowed"].outcome is ProbeOutcome.INCONCLUSIVE


def test_a_probe_depending_on_a_control_that_did_not_pass_is_inconclusive() -> None:
    control = _probe("control.python", expected=Expectation.ALLOWED)
    deny = _probe("read-deny.x", depends_on=("control.python",))
    failing = _results(_plan(control, deny), {"control.python": 1, "read-deny.x": 0}, {})
    assert failing["control.python"].outcome is ProbeOutcome.FAIL
    assert failing["read-deny.x"].outcome is ProbeOutcome.INCONCLUSIVE
    assert "control.python" in failing["read-deny.x"].detail
    passing = _results(_plan(control, deny), {"control.python": 0, "read-deny.x": 0}, {})
    assert passing["read-deny.x"].outcome is ProbeOutcome.PASS


def test_a_probe_that_was_not_observed_is_not_run_and_differs_from_inconclusive() -> None:
    control = _probe("control.python", expected=Expectation.ALLOWED)
    deny = _probe("read-deny.x", depends_on=("control.python",))
    other = _probe("read-deny.y")
    results = _results(
        _plan(control, deny, other),
        {"control.python": None, "read-deny.x": 0, "read-deny.y": None},
        {},
    )
    assert results["control.python"].outcome is ProbeOutcome.NOT_RUN
    assert results["read-deny.y"].outcome is ProbeOutcome.NOT_RUN
    assert results["read-deny.x"].outcome is ProbeOutcome.INCONCLUSIVE
    assert ProbeOutcome.NOT_RUN.value != ProbeOutcome.INCONCLUSIVE.value
    assert {outcome.value for outcome in ProbeOutcome} == {
        "pass",
        "fail",
        "not_run",
        "inconclusive",
    }


def test_a_blocked_probe_that_saw_its_target_fails() -> None:
    deny = _probe("read-deny.x")
    results = _results(_plan(deny), {"read-deny.x": 2}, {})
    assert results["read-deny.x"].outcome is ProbeOutcome.FAIL
