"""``init`` with the real ``claude`` executable and the real sandbox, without a login."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from crossguard_contracts import Manifest
from crossguard_harness.cli import EXIT_OK
from crossguard_harness.policy_bundle import default_policy_dir
from crossguard_harness.scripted_model import ScriptedModel, bash_call
from crossguard_harness.upstream import descriptor_hash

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


STANDIN = Path(__file__).parent / "upstream" / "standin_server.py"
ECHO: dict[str, object] = {
    "name": "echo",
    "description": "Echo the arguments.",
    "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
}
# Added to a copy of the shipped pack, for this test only: one refusal for each of the two
# decisions that are made about a call to an upstream tool.
TEST_RULES = """package crossguard

denies contains hit if {
	input.request.tool == "%s"
	hit := {"order": 1, "rule_id": "test.%s", "reason": "test", "would_change_if": "test"}
}
"""


def _attach_stand_ins(real_cli: RealCli, behaviours: list[str]) -> Path:
    """A manifest with one server per behaviour, and a ``docker`` that starts the stand-in."""
    home, workspace = Path(real_cli.home), Path(real_cli.workspace)
    tools, record, bin_dir = home / "tools.json", home / "record.txt", home / "stand-in-bin"
    tools.write_text(json.dumps([ECHO]), encoding="utf-8")
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text(
        '#!/bin/sh\nfor last in "$@"; do :; done\nname=${last##*/}\n'
        f'exec "{sys.executable}" -I "{STANDIN}" --tools "{tools}" --record "{record}" '
        '--behaviour "${name%@*}"\n',
        encoding="utf-8",
    )
    docker.chmod(0o755)
    real_cli.environ["PATH"] = f"{bin_dir}{os.pathsep}{real_cli.environ['PATH']}"
    path = workspace / "security-arch.yaml"
    manifest = Manifest.from_yaml(path.read_text(encoding="utf-8")).model_dump(mode="json")
    server = {"image_digest": "sha256:" + "0" * 64, "tools": {"echo": descriptor_hash(ECHO)}}
    manifest["agent"]["profiles"]["default"]["mcp_servers"] = [
        *({"name": name, "image": f"local/{name}", **server} for name in behaviours),
        {"name": "away", "image": "local/normal", "egress": ["example.com"], **server},
    ]
    path.write_text(json.dumps(manifest), encoding="utf-8")
    identity = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid"]
    for args in (
        [*identity, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "servers", path.name],
        ["update-ref", "refs/remotes/origin/main", "HEAD"],
    ):
        subprocess.run(["git", *args], cwd=workspace, env=real_cli.environ, check=True)
    return record


@pytest.mark.integration
def test_replay_says_refused_only_for_calls_the_server_did_not_get(real_cli: RealCli) -> None:
    got = ["normal", "is-error", "refusal-text", "error-call", "exit-after-initialize"]
    kept_back = ["garbage", "paged"]
    record = _attach_stand_ins(real_cli, [*got, *kept_back])
    policy = Path(real_cli.home, "policy")
    shutil.copytree(default_policy_dir(), policy)
    for name, tool in (("hook", "mcp__crossguard__garbage__echo"), ("proxy", "paged__echo")):
        rule = TEST_RULES % (tool, name)
        (policy / "crossguard" / f"test_only_{name}.rego").write_text(rule, encoding="utf-8")
    real_cli.policy_dir = str(policy)

    where = ("--profile", "default", "--workspace", real_cli.workspace)
    assert real_cli.harness("init", *where) == EXIT_OK, real_cli.err.getvalue()
    rows: list[tuple[str, dict[str, object]]] = []
    for name in [*got, *kept_back]:
        rows.append((f"mcp__crossguard__{name}__echo", {"text": "hi"}))
    rows.append(("mcp__crossguard__normal__echo", {"text": 1}))
    rows.append(("mcp__crossguard__away__echo", {}))
    rows.append(("Read", {"file_path": f"{real_cli.workspace}/missing.txt"}))
    calls = Path(real_cli.home, "calls.jsonl")
    lines = [json.dumps({"tool_name": name, "tool_input": given}) for name, given in rows]
    calls.write_text("\n".join(lines), encoding="utf-8")
    assert real_cli.harness("replay", *where, "--calls", str(calls)) == EXIT_OK
    *played, last = [json.loads(line) for line in real_cli.out.getvalue().splitlines()]
    seen = [(row["outcome"], row["by"], row["proxy_stage"]) for row in played]
    assert seen == [
        ("started", None, "answered"),
        ("started", None, "tool_error"),
        ("started", None, "tool_error"),
        ("started", None, "failed"),
        ("unknown", None, "no_answer"),
        ("refused", "decision_point", None),
        ("refused", "decision_point", "refused"),
        ("refused", "proxy", "refused"),
        ("harness_error", None, None),
        ("unknown", None, None),
    ]
    assert (played[5]["rule_id"], played[6]["proxy_rule_id"]) == ("test.hook", "test.proxy")
    assert record.read_text(encoding="utf-8").split() == got
    report = last["session"]
    assert (report["server_failures"], report["unclear_calls"]) == (1, 1)
    states = {server["name"]: server for server in report["servers"]}
    assert [name for name, state in states.items() if state["started"]] == [*got, *kept_back]
    assert states["away"]["reason"] == "egress_not_supported"
