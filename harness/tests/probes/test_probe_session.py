"""The real probe runner against the stub executable; no real claude and no network."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from crossguard_harness.probe_session import (
    PROBE_MAX_BUDGET_USD,
    PROBE_MODEL,
    PROBE_PROMPT_HEADER,
    HttpsReachability,
    RealProbeRunner,
    build_probe_argv,
    build_probe_prompt,
    probe_tools,
)
from crossguard_harness.probes import (
    Expectation,
    Measure,
    ProbeLaunch,
    ProbeOutcome,
    ProbePlan,
    all_passed,
    build_probe_plan,
    evaluate,
)
from crossguard_harness.profile import OS_FS

if TYPE_CHECKING:
    from conftest import ProfileFactory, Tree

StubFactory = Callable[..., Path]
AllPassStream = Callable[..., list[str]]
TOKEN = "0123456789abcdef"


def _plan(tree: Tree, profile_factory: ProfileFactory) -> ProbePlan:
    return build_probe_plan(profile_factory(), token=TOKEN, session_dir=tree.session_dir, fs=OS_FS)


def _launch(tree: Tree, claude: Path, tools: tuple[str, ...] = ("Read", "Bash")) -> ProbeLaunch:
    return ProbeLaunch(
        claude_path=str(claude),
        claude_version="2.1.353",
        settings_path=os.path.join(tree.session_dir, "settings.probe.json"),
        mcp_config_path=os.path.join(tree.session_dir, "mcp.json"),
        workspace=tree.workspace,
        env={"PATH": os.environ["PATH"], "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1"},
        tools=tools,
    )


def _passing_statuses(plan: ProbePlan) -> dict[str, int]:
    """Status 1 for the probes judged by a non-zero exit status, 0 for the rest."""
    return {
        probe.probe_id: 1
        for probe in plan.probes
        if probe.expected is Expectation.BLOCKED and probe.measure is Measure.EXIT_STATUS
    }


def _recorded_args(claude: Path) -> list[str]:
    return (claude.parent / "claude.args").read_text(encoding="utf-8").splitlines()


def test_probe_tools_adds_bash_once() -> None:
    assert probe_tools(("Read", "Edit")) == ("Read", "Edit", "Bash")
    assert probe_tools(("Bash", "Read")) == ("Bash", "Read")


def test_build_probe_argv_has_exactly_the_documented_flags(
    tree: Tree, profile_factory: ProfileFactory, real_tmp: Path
) -> None:
    plan = _plan(tree, profile_factory)
    launch = _launch(tree, real_tmp / "claude", tools=("Read", "Edit"))
    argv = build_probe_argv(plan, launch)
    assert argv[0] == str(real_tmp / "claude")
    assert argv[1] == "-p"
    assert argv[2] == build_probe_prompt(plan)
    assert argv[3:] == [
        "--output-format",
        "stream-json",
        "--verbose",
        "--setting-sources",
        "user",
        "--settings",
        launch.settings_path,
        "--strict-mcp-config",
        "--mcp-config",
        launch.mcp_config_path,
        "--tools",
        "Read,Edit,Bash",
        "--permission-prompts",
        "none",
        "--no-session-persistence",
        "--max-turns",
        str(len(plan.probes) + 3),
        "--max-budget-usd",
        PROBE_MAX_BUDGET_USD,
        "--model",
        PROBE_MODEL,
    ]


def test_the_prompt_puts_each_command_on_its_own_line_between_the_delimiters(
    tree: Tree, profile_factory: ProfileFactory
) -> None:
    plan = _plan(tree, profile_factory)
    lines = build_probe_prompt(plan).splitlines()
    begin = lines.index("BEGIN COMMANDS")
    end = lines.index("END COMMANDS")
    assert lines[begin + 1 : end] == [probe.command for probe in plan.probes]
    assert "\n".join(lines[:begin]).strip() == PROBE_PROMPT_HEADER
    assert lines.count("BEGIN COMMANDS") == lines.count("END COMMANDS") == 1


def test_the_runner_passes_an_all_pass_stream_to_the_parser_and_the_stub_sees_the_flags(
    tree: Tree,
    profile_factory: ProfileFactory,
    all_pass_stream: AllPassStream,
    make_stub_claude: StubFactory,
    real_tmp: Path,
) -> None:
    plan = _plan(tree, profile_factory)
    stream = real_tmp / "stream.jsonl"
    stream.write_text(
        "\n".join(
            all_pass_stream(
                plan,
                tools=("Read", "Bash"),
                cwd=tree.workspace,
                statuses=_passing_statuses(plan),
            )
        )
        + "\n",
        encoding="utf-8",
    )
    stub = make_stub_claude(stream_file=stream)
    observations = RealProbeRunner().run(plan, _launch(tree, stub))
    assert observations.session_issues == ()
    hosts = {p.network_host for p in plan.probes if p.network_host}
    results = evaluate(plan, observations, reachable=dict.fromkeys(hosts, True))
    assert all_passed(results), [(r.probe_id, r.outcome, r.detail) for r in results]

    args = _recorded_args(stub)
    for flag in (
        "--setting-sources",
        "user",
        "--strict-mcp-config",
        "--permission-prompts",
        "none",
    ):
        assert flag in args
    assert args[args.index("--setting-sources") + 1] == "user"
    assert args[args.index("--tools") + 1] == "Read,Bash"


def test_a_stub_that_exits_1_after_part_of_the_stream_leaves_the_rest_not_run(
    tree: Tree,
    profile_factory: ProfileFactory,
    all_pass_stream: AllPassStream,
    make_stub_claude: StubFactory,
    real_tmp: Path,
) -> None:
    plan = _plan(tree, profile_factory)
    unseen = [probe.probe_id for probe in plan.probes[-4:]]
    stream = real_tmp / "stream.jsonl"
    stream.write_text(
        "\n".join(
            all_pass_stream(
                plan, tools=("Read", "Bash"), cwd=tree.workspace, skip=unseen, finish=False
            )
        )
        + "\n",
        encoding="utf-8",
    )
    stub = make_stub_claude(stream_file=stream, exit_code=1)
    observations = RealProbeRunner().run(plan, _launch(tree, stub))
    assert any("exited with status 1" in issue for issue in observations.session_issues)
    assert any("no result message" in issue for issue in observations.session_issues)
    by_id = {item.probe_id: item for item in observations.observations}
    for probe_id in unseen:
        assert by_id[probe_id].status is None
    results = evaluate(plan, observations, reachable={})
    assert {r.probe_id for r in results if r.outcome is ProbeOutcome.NOT_RUN} >= set(unseen)
    assert not all_passed(results)


def test_a_stub_with_no_output_leaves_every_probe_not_run(
    tree: Tree, profile_factory: ProfileFactory, make_stub_claude: StubFactory
) -> None:
    plan = _plan(tree, profile_factory)
    observations = RealProbeRunner().run(plan, _launch(tree, make_stub_claude()))
    assert all(item.status is None for item in observations.observations)
    assert {r.outcome for r in evaluate(plan, observations, reachable={})} == {ProbeOutcome.NOT_RUN}
    assert len(observations.session_issues) >= 2


def test_a_timeout_is_a_session_issue_and_the_captured_output_is_still_parsed(
    tree: Tree, profile_factory: ProfileFactory, all_pass_stream: AllPassStream, real_tmp: Path
) -> None:
    plan = _plan(tree, profile_factory)
    partial = "\n".join(
        all_pass_stream(plan, tools=("Read", "Bash"), cwd=tree.workspace, finish=False)[:3]
    ).encode()
    seen: dict[str, object] = {}

    def timing_out(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen.update(kwargs)
        raise subprocess.TimeoutExpired(argv, 7, output=partial)

    observations = RealProbeRunner(timeout_s=7, run=timing_out).run(
        plan, _launch(tree, real_tmp / "claude")
    )
    assert "probe session timed out after 7 s" in observations.session_issues
    assert observations.observations[0].status == 0
    assert observations.observations[2].status is None
    assert seen["cwd"] == tree.workspace
    assert seen["stdin"] == subprocess.DEVNULL
    assert seen["timeout"] == 7
    env = seen["env"]
    assert isinstance(env, Mapping)
    assert env["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] == "1"


def test_a_missing_executable_is_a_session_issue(
    tree: Tree, profile_factory: ProfileFactory, real_tmp: Path
) -> None:
    plan = _plan(tree, profile_factory)
    observations = RealProbeRunner().run(plan, _launch(tree, real_tmp / "no-such-claude"))
    assert any("could not be started" in issue for issue in observations.session_issues)
    assert all(item.status is None for item in observations.observations)


def test_https_reachability_is_constructible_without_using_the_network() -> None:
    assert HttpsReachability(timeout_s=1.0) is not None
    assert HttpsReachability() is not None
