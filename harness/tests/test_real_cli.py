"""``init`` with the real ``claude`` executable and the real sandbox, without a login."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from crossguard_harness.cli import EXIT_OK
from crossguard_harness.scripted_model import ScriptedModel, bash_call

if TYPE_CHECKING:
    from conftest import RealCli


@pytest.mark.integration
def test_init_passes_with_the_real_executable_and_sandbox(real_cli: RealCli) -> None:
    """Every probe is observed, also those that name a path under a ``Read`` deny rule."""
    status = real_cli.harness("init", "--profile", "default", "--workspace", real_cli.workspace)
    assert status == EXIT_OK, real_cli.err.getvalue()
    report = real_cli.out.getvalue()
    for probe in ("credential-stores", "secret-paths", "harness-home", "home"):
        assert f"probe read-deny.{probe}: observed blocked" in report
    assert "probe control.env-names: observed blocked" in report
    assert "install record: " in report


@pytest.mark.integration
def test_exec_and_replay_with_the_real_executable(real_cli: RealCli) -> None:
    where = ("--profile", "default", "--workspace", real_cli.workspace)
    assert real_cli.harness("init", *where) == EXIT_OK, real_cli.err.getvalue()

    script = "cat .env; echo out; exit 5"
    assert real_cli.harness("exec", *where, "--", "/bin/sh", "-c", script) == EXIT_OK
    result = json.loads(real_cli.out.getvalue())
    assert (result["exit_status"], result["stdout"]) == (5, "out\n")

    calls = Path(real_cli.home, "calls.jsonl")
    rows: list[dict[str, object]] = [
        {"tool_name": "Bash", "tool_input": {"command": "exit 3"}},
        {"tool_name": "Write", "tool_input": {"file_path": "new.txt", "content": "x"}},
        {"tool_name": "Read", "tool_input": {"file_path": f"{real_cli.workspace}/.env"}},
    ]
    calls.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    assert real_cli.harness("replay", *where, "--calls", str(calls)) == EXIT_OK
    *played, last = [json.loads(line) for line in real_cli.out.getvalue().splitlines()]
    assert [row["outcome"] for row in played] == ["started", "started", "refused"]
    assert played[0]["exit_status"] == 3
    assert Path(real_cli.workspace, "new.txt").read_text(encoding="utf-8") == "x"
    assert (last["session"]["harness_on"], last["session"]["harness_errors"]) == (True, 0)

    assert real_cli.harness("decisions", "--session", last["session"]["session"]) == EXIT_OK
    assert len(real_cli.out.getvalue().splitlines()) == last["session"]["decisions"]


@pytest.mark.integration
def test_an_unattended_run_writes_its_report(real_cli: RealCli) -> None:
    where = ("--profile", "default", "--workspace", real_cli.workspace)
    assert real_cli.harness("init", *where) == EXIT_OK, real_cli.err.getvalue()
    report = Path(real_cli.home, "report.json")
    with ScriptedModel([bash_call("echo x > made.txt")]) as model:
        real_cli.environ = model.environment(real_cli.environ)
        status = real_cli.harness(
            "run", *where, "--unattended", "--report", str(report), "--", "-p", "x"
        )
    assert status == 0, real_cli.err.getvalue()
    found = json.loads(report.read_text(encoding="utf-8"))
    assert (found["status"], found["harness_on"], found["decisions"]) == ("completed", True, 1)
    assert Path(real_cli.workspace, "made.txt").exists()
