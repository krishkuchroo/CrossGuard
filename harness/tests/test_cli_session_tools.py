"""``run --unattended``, ``run --report``, ``exec`` and ``replay``, with stand-ins for the agent."""

from __future__ import annotations

import base64
import io
import json
import os
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, TextIO

import pytest

from crossguard_harness.base import HarnessError
from crossguard_harness.cli import EXIT_NOT_RUN, EXIT_OK, EXIT_REFUSED, main_parser, run
from crossguard_harness.launch import LaunchPlan
from crossguard_harness.probes import ProbeLaunch
from crossguard_harness.replay import MAX_CALLS, read_calls
from crossguard_harness.sandbox_exec import (
    MAX_PROGRAM_BYTES,
    MAX_TIMEOUT_S,
    ExecResult,
    exec_command,
    parse_exec_output,
    run_in_sandbox,
)
from crossguard_harness.scripted_model import call_id

if TYPE_CHECKING:
    from conftest import Wired, WiredFactory

CHILD_STATUS = 7


def _call(setup: Wired, command: str, workspace: str, *rest: str) -> int:
    argv = [command, "--profile", "default", "--workspace", workspace, *rest]
    return run(main_parser().parse_args(argv), setup.deps)


def _ready(wired: WiredFactory, workspace: str, **options: Any) -> Wired:
    setup = wired(child_status=CHILD_STATUS, **options)
    assert _call(setup, "init", workspace) == EXIT_OK, setup.err.getvalue()
    for stream in (setup.out, setup.err):
        stream.seek(0)
        stream.truncate()
    return setup


def _report(path: Path) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def test_unattended_without_a_prompt_is_refused(wired: WiredFactory, git_workspace: str) -> None:
    setup = _ready(wired, git_workspace)
    assert _call(setup, "run", git_workspace, "--unattended") == EXIT_REFUSED
    assert "nobody watches" in setup.err.getvalue()
    assert setup.spawned == []


@pytest.mark.parametrize("unattended", [True, False])
def test_only_an_unattended_session_accepts_edits_in_advance(
    wired: WiredFactory, git_workspace: str, real_tmp: Path, unattended: bool
) -> None:
    setup = _ready(wired, git_workspace)
    path = real_tmp / "report.json"
    flags = ["--unattended"] if unattended else []
    status = _call(
        setup, "run", git_workspace, *flags, "--report", str(path), "--", "-p", "a prompt"
    )
    assert status == CHILD_STATUS
    settings = _report(Path(setup.spawned[0].session_dir, "settings.json"))
    assert settings["permissions"]["defaultMode"] == ("acceptEdits" if unattended else "default")
    assert settings["hooks"]["PreToolUse"]
    report = _report(path)
    assert (report["status"], report["exit_status"]) == ("completed", CHILD_STATUS)
    assert report["harness_on"] is True
    assert report["unattended"] is unattended
    assert report["session"] == os.path.basename(setup.spawned[0].session_dir)
    assert path.stat().st_mode & 0o777 == 0o600


def test_the_report_says_when_no_agent_ran(
    wired: WiredFactory, git_workspace: str, real_tmp: Path
) -> None:
    path = real_tmp / "report.json"
    assert _call(wired(), "run", git_workspace, "--report", str(path)) == EXIT_REFUSED
    report = _report(path)
    assert (report["status"], report["harness_on"]) == ("not_started", False)
    assert report["exit_status"] is None
    assert "no install record" in report["reason"]


def test_a_report_after_a_service_that_did_not_start(
    wired: WiredFactory, git_workspace: str, real_tmp: Path
) -> None:
    setup = _ready(wired, git_workspace, pdp_fails=True)
    path = real_tmp / "report.json"
    assert _call(setup, "run", git_workspace, "--report", str(path)) == EXIT_REFUSED
    report = _report(path)
    assert (report["status"], report["harness_on"]) == ("not_started", False)
    assert "policy decision point" in report["reason"]


def test_a_report_path_that_cannot_be_written_is_refused_before_the_session(
    wired: WiredFactory, git_workspace: str, real_tmp: Path
) -> None:
    setup = _ready(wired, git_workspace)
    for path in (str(real_tmp), str(real_tmp / "none" / "report.json")):
        assert _call(setup, "run", git_workspace, "--report", path) == EXIT_REFUSED
    assert setup.spawned == []


def _play(command: str) -> subprocess.CompletedProcess[str]:
    """Run the fixed command of ``exec`` in a shell, as the Bash tool does, without a sandbox."""
    env = {"PATH": os.environ["PATH"]}
    return subprocess.run(["bash", "-c", command], capture_output=True, text=True, env=env)


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        ([sys.executable, "-c", "print('a=b'); raise SystemExit(5)"], (5, "a=b\n")),
        (["/bin/sh", "-c", "kill -9 $$"], (137, "")),
        (["/no/such/program"], (127, "")),
        (["/bin/echo", "$HOME", "`x`", "é", "*"], (0, "$HOME `x` é *\n")),
    ],
)
def test_the_fixed_command_passes_the_program_on_unchanged(
    argv: list[str], expected: tuple[int, str]
) -> None:
    result = parse_exec_output(_play(exec_command(argv, timeout_s=30)).stdout)
    assert result is not None
    assert (result.exit_status, result.stdout) == expected
    assert (result.status, result.timed_out) == ("completed", False)


def test_a_program_past_its_limit_is_ended_and_marked() -> None:
    result = parse_exec_output(_play(exec_command(["/bin/sleep", "60"], timeout_s=1)).stdout)
    assert result is not None
    assert result.timed_out


def test_a_program_cannot_print_a_result_of_its_own() -> None:
    line = "CGEXEC:" + base64.b64encode(json.dumps([0, False, "", ""]).encode()).decode()
    program = [sys.executable, "-c", f"print({line!r}); raise SystemExit(9)"]
    result = parse_exec_output(_play(exec_command(program, timeout_s=30)).stdout)
    assert result is not None
    assert result.exit_status == 9


def test_limits_of_exec() -> None:
    with pytest.raises(HarnessError, match="no program"):
        exec_command([], timeout_s=1)
    for limit in (0, MAX_TIMEOUT_S + 1):
        with pytest.raises(HarnessError, match="time limit"):
            exec_command(["x"], timeout_s=limit)
    with pytest.raises(HarnessError, match="more than"):
        exec_command(["x" * MAX_PROGRAM_BYTES], timeout_s=1)


@pytest.mark.parametrize("text", ["", "CGEXEC:!!", "CGEXEC:e30=", "CGEXEC:WzFd"])
def test_output_without_a_usable_result_line_gives_nothing(text: str) -> None:
    assert parse_exec_output(text) is None


def _launch(workspace: str) -> ProbeLaunch:
    return ProbeLaunch(
        claude_path="/x/claude",
        claude_version="2.1.353",
        settings_path="/x/settings.probe.json",
        mcp_config_path="/x/mcp.json",
        workspace=workspace,
        env={"PATH": "/bin"},
        tools=("Bash",),
    )


def test_a_session_without_a_result_is_not_run(real_tmp: Path) -> None:
    def silent(argv: Sequence[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")

    def missing(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError(2, "No such file or directory")

    for stand_in, reason in ((silent, "status 1"), (missing, "could not be started")):
        result = run_in_sandbox(["true"], _launch(str(real_tmp)), run=stand_in)
        assert (result.status, result.exit_status) == ("not_run", None)
        assert reason in (result.reason or "")


@pytest.mark.parametrize(
    ("result", "status"),
    [(ExecResult("completed", exit_status=4), EXIT_OK), (ExecResult("not_run"), EXIT_NOT_RUN)],
)
def test_exec_prints_one_object_and_keeps_no_session(
    wired: WiredFactory, git_workspace: str, harness_home: str, result: ExecResult, status: int
) -> None:
    setup = _ready(wired, git_workspace)
    seen: list[tuple[tuple[str, ...], ProbeLaunch]] = []

    def stand_in(program: tuple[str, ...], launch: ProbeLaunch, *, timeout_s: int) -> ExecResult:
        assert timeout_s == 60
        assert os.path.exists(launch.settings_path)
        seen.append((program, launch))
        return result

    setup.deps = replace(setup.deps, run_in_sandbox=stand_in)
    assert _call(setup, "exec", git_workspace, "--", "/bin/ls", "-l") == status
    assert json.loads(setup.out.getvalue())["exit_status"] == result.exit_status
    assert seen[0][0] == ("/bin/ls", "-l")
    assert os.listdir(os.path.join(harness_home, "sessions")) == []


def test_exec_needs_an_install_record(wired: WiredFactory, git_workspace: str) -> None:
    assert _call(wired(), "exec", git_workspace, "--", "/bin/ls") == EXIT_REFUSED


@pytest.mark.parametrize(
    "text",
    ["", "not json", "[]", '{"tool_name": "Bash"}', '{"tool_name": "", "tool_input": {}}'],
)
def test_input_that_is_no_tool_call_is_refused(text: str) -> None:
    with pytest.raises(HarnessError):
        read_calls(io.StringIO(text))


def test_calls_are_read_in_the_form_of_the_hook_input_up_to_a_limit() -> None:
    line = '{"session_id": "x", "tool_name": "Bash", "tool_input": {"command": "ls"}}\n'
    assert [call.name for call in read_calls(io.StringIO(line * MAX_CALLS))] == ["Bash"] * MAX_CALLS
    with pytest.raises(HarnessError, match="calls were given"):
        read_calls(io.StringIO(line * (MAX_CALLS + 1)))


def test_replay_prints_one_row_per_call_and_then_the_report(
    wired: WiredFactory, git_workspace: str
) -> None:
    setup = _ready(wired, git_workspace)
    plans: list[LaunchPlan] = []

    def stand_in(plan: LaunchPlan, output: TextIO) -> int:
        plans.append(plan)
        block = {"type": "tool_result", "tool_use_id": call_id(0), "content": "ok"}
        output.write(json.dumps({"type": "user", "message": {"content": [block]}}) + "\n")
        return 0

    line = json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}})
    setup.deps = replace(setup.deps, spawn_captured=stand_in, stdin=io.StringIO(f"{line}\n{line}"))
    assert _call(setup, "replay", git_workspace) == EXIT_OK, setup.err.getvalue()
    rows = [json.loads(row) for row in setup.out.getvalue().splitlines()]
    assert [row["outcome"] for row in rows[:2]] == ["started", "not_run"]
    assert rows[2]["session"]["unattended"] is True
    assert rows[2]["session"]["harness_on"] is True
    assert plans[0].env["ANTHROPIC_BASE_URL"].startswith("http://127.0.0.1:")
