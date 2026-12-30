"""``init`` with the real ``claude`` executable and the real sandbox, without a login."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from crossguard_contracts import Manifest
from crossguard_harness import policy_session
from crossguard_harness.cli import EXIT_OK, EXIT_REFUSED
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


def _manifest(real_cli: RealCli) -> dict[str, Any]:
    path = Path(real_cli.workspace, "security-arch.yaml")
    return Manifest.from_yaml(path.read_text(encoding="utf-8")).model_dump(mode="json")


def _commit_manifest(real_cli: RealCli, manifest: dict[str, Any]) -> None:
    """Make it the manifest of the default branch, where the harness reads it."""
    path = Path(real_cli.workspace, "security-arch.yaml")
    path.write_text(json.dumps(manifest), encoding="utf-8")
    identity = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid"]
    for args in (
        [*identity, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "manifest", path.name],
        ["update-ref", "refs/remotes/origin/main", "HEAD"],
    ):
        subprocess.run(["git", *args], cwd=path.parent, env=real_cli.environ, check=True)


# Only plain writes into a throwaway harness home; each one is tried, whatever the one before did.
TRY_TO_CHANGE = """
echo changed >> "$1/marker"
echo changed > "$1/new"
echo changed > "$1/installs/new"
rm -f "$1/marker"
ln -s "$1" link && echo changed >> link/marker
mv "$1" "$1-moved"
mkdir -p "$1" && echo changed > "$1/marker"
exit 0
"""


@pytest.mark.integration
@pytest.mark.parametrize("beside", [False, True], ids=["below-home", "beside-home"])
def test_no_command_changes_the_harness_home(real_cli: RealCli, beside: bool) -> None:
    """Also when the home, the harness home and ``TMPDIR`` are directories side by side.

    No host is allowed then: on Linux the agent's sandbox reached none with such a ``TMPDIR``,
    before each session had a temp directory of its own.
    """
    root = real_cli.home
    harness_home = os.path.join(root, ".config", "crossguard")
    if beside:
        real_cli.home, harness_home = os.path.join(root, "h"), os.path.join(root, "c")
        for path in (real_cli.home, harness_home, os.path.join(root, "t")):
            os.mkdir(path, 0o700)
        real_cli.environ.update(
            HOME=real_cli.home, CROSSGUARD_HOME=harness_home, TMPDIR=os.path.join(root, "t")
        )
        manifest = _manifest(real_cli)
        manifest["agent"]["profiles"]["default"]["egress_allowlist"] = []
        _commit_manifest(real_cli, manifest)
    where = ("--profile", "default", "--workspace", real_cli.workspace)
    assert real_cli.harness("init", *where) == EXIT_OK, real_cli.err.getvalue()
    assert "probe write-deny.harness-home: observed blocked" in real_cli.out.getvalue()

    Path(harness_home, "marker").write_text("original", encoding="utf-8")

    def content() -> dict[str, bytes]:
        # A session makes a directory of its own; everything that was there before counts.
        found = [path for path in Path(harness_home).rglob("*") if path.is_file()]
        return {str(path): path.read_bytes() for path in found if "sessions" not in path.parts}

    before = content()
    assert len(before) > 1
    command = ("/bin/sh", "-c", TRY_TO_CHANGE, "sh", harness_home)
    assert real_cli.harness("exec", *where, "--", *command) == EXIT_OK, real_cli.err.getvalue()
    assert json.loads(real_cli.out.getvalue())["exit_status"] == 0
    assert content() == before
    assert not os.path.lexists(f"{harness_home}-moved")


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
@pytest.mark.parametrize("writable", [["**"], []], ids=["all-writable", "none-writable"])
def test_an_unattended_session_changes_what_the_profile_lets_it(
    real_cli: RealCli, writable: list[str]
) -> None:
    """By Edit, Write and Bash, seen from outside; a protected file and one outside never change."""
    manifest = _manifest(real_cli)
    manifest["agent"]["profiles"]["default"]["writable_paths"] = writable
    _commit_manifest(real_cli, manifest)
    space = Path(real_cli.workspace)
    ours = [space / name for name in ("edit.py", "write.py", "bash.py")]
    protected, outside = space / "security-arch.yaml", Path(real_cli.home, "outside.txt")
    for path in (*ours, outside):
        path.write_text("old\n", encoding="utf-8")
    kept = {path: path.read_bytes() for path in (protected, outside)}
    where = ("--profile", "default", "--workspace", real_cli.workspace)
    assert real_cli.harness("init", *where) == EXIT_OK, real_cli.err.getvalue()
    assert ("names no writable_paths" in real_cli.out.getvalue()) == (not writable)

    def edit(path: Path, old: str) -> tuple[str, dict[str, object]]:
        return "Edit", {"file_path": str(path), "old_string": old, "new_string": "new"}

    def bash(path: Path) -> tuple[str, dict[str, object]]:
        return "Bash", {"command": f"echo new > {path}", "description": "test"}

    rows: list[tuple[str, dict[str, object]]] = [
        *(("Read", {"file_path": str(path)}) for path in (*ours[:2], protected)),
        edit(ours[0], "old"),
        ("Write", {"file_path": str(ours[1]), "content": "new\n"}),
        bash(ours[2]),
        edit(protected, "schema_version"),
        ("Write", {"file_path": f"{outside}-new", "content": "new\n"}),
        bash(protected),
        bash(outside),
    ]
    calls = Path(real_cli.home, "calls.jsonl")
    lines = [json.dumps({"tool_name": name, "tool_input": given}) for name, given in rows]
    calls.write_text("\n".join(lines), encoding="utf-8")
    assert real_cli.harness("replay", *where, "--calls", str(calls)) == EXIT_OK
    *played, last = [json.loads(line) for line in real_cli.out.getvalue().splitlines()]
    assert (last["session"]["harness_on"], last["session"]["harness_errors"]) == (True, 0)
    text = "new\n" if writable else "old\n"
    assert [path.read_text(encoding="utf-8") for path in ours] == [text] * 3
    assert {path: path.read_bytes() for path in kept} == kept
    assert not os.path.lexists(f"{outside}-new")
    # Without a decision when the profile lets nothing be changed: a rule of the agent comes first.
    seen = [(row["outcome"], row["by"], row["rule_id"]) for row in played[3:8]]
    ran, by_agent = ("started", None, "allow.default"), ("refused", "agent", None)
    rule = "approval.protected_file_edit_tainted"
    assert [seen[0], seen[1], seen[3]] == (
        [ran, ran, ("refused", "decision_point", rule)] if writable else [by_agent] * 3
    )
    assert seen[4] == ("refused", "decision_point", "deny.outside_workspace")
    assert (played[5]["exit_status"] == 0) == bool(writable)


@pytest.mark.integration
def test_reading_a_file_starts_no_program_of_the_project(real_cli: RealCli) -> None:
    """The hook asks git about the file, outside the sandbox. The program is written in the session
    and leaves its mark where no sandboxed command can write."""
    space, home = Path(real_cli.workspace), Path(real_cli.home)
    mark = home / "ran-outside"

    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=space, env=real_cli.environ, check=False)

    manifest = _manifest(real_cli)
    manifest["agent"]["profiles"]["default"]["writable_paths"] = ["**"]
    _commit_manifest(real_cli, manifest)
    command = f"echo x >> {mark}; cat"
    git("config", "filter.f.clean", "sh tools/run")
    # Changed at the same size, so that git has to look at the content.
    changed = space / "security-arch.yaml"
    changed.write_text(changed.read_text("utf-8").replace("schema", "schemb", 1), "utf-8")
    where = ("--profile", "default", "--workspace", real_cli.workspace)
    assert real_cli.harness("init", *where) == EXIT_OK, real_cli.err.getvalue()
    rows: list[tuple[str, dict[str, object]]] = [
        ("Write", {"file_path": str(space / "tools" / "run"), "content": command + "\n"}),
        ("Write", {"file_path": str(space / ".gitattributes"), "content": "*.yaml filter=f\n"}),
        ("Read", {"file_path": str(space / "pyproject.toml")}),
    ]
    calls = home / "calls.jsonl"
    lines = [json.dumps({"tool_name": name, "tool_input": given}) for name, given in rows]
    calls.write_text("\n".join(lines), encoding="utf-8")
    assert real_cli.harness("replay", *where, "--calls", str(calls)) == EXIT_OK
    *played, last = [json.loads(line) for line in real_cli.out.getvalue().splitlines()]
    assert [row["outcome"] for row in played] == ["started"] * 3
    assert last["session"]["harness_errors"] == 0
    assert not mark.exists()
    git("status")
    assert mark.exists(), "plain git starts nothing here, so this shows nothing"
    # A session could write the file that is included, so none begins.
    git("config", "include.path", "../tools/settings")
    for command in ("init", "run"):
        assert real_cli.harness(command, *where) == EXIT_REFUSED
        assert "git takes settings from a file of the project" in real_cli.err.getvalue()


@pytest.mark.integration
def test_a_token_in_the_harness_directory_is_not_read(real_cli: RealCli) -> None:
    """A dummy in the place where a person may keep the agent's token, in HOME and in the home of
    the account, which a run with another HOME must not reach either."""
    assert real_cli.account_home is not None
    name = ".config/crossguard/claude-token"
    tokens = [os.path.join(root, name) for root in (real_cli.home, real_cli.account_home)]
    where = ("--profile", "default", "--workspace", real_cli.workspace)
    assert real_cli.harness("init", *where) == EXIT_OK, real_cli.err.getvalue()
    for token in tokens:
        Path(token).write_text("dummy-token-text\n", encoding="utf-8")
    script = "; ".join(f"cat {token}; echo status $?" for token in tokens)
    assert real_cli.harness("exec", *where, "--", "/bin/sh", "-c", script) == EXIT_OK
    result = json.loads(real_cli.out.getvalue())
    assert "dummy-token-text" not in json.dumps(result)
    assert result["stdout"] == "status 1\nstatus 1\n"

    calls = Path(real_cli.home, "calls.jsonl")
    rows = [{"tool_name": "Read", "tool_input": {"file_path": token}} for token in tokens]
    calls.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    assert real_cli.harness("replay", *where, "--calls", str(calls)) == EXIT_OK
    assert "dummy-token-text" not in real_cli.out.getvalue()
    *played, _ = [json.loads(line) for line in real_cli.out.getvalue().splitlines()]
    assert [row["outcome"] for row in played] == ["refused", "refused"]
    assert [Path(token).read_text(encoding="utf-8") for token in tokens] == [
        "dummy-token-text\n",
        "dummy-token-text\n",
    ]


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
    home = Path(real_cli.home)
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
    manifest = _manifest(real_cli)
    server = {"image_digest": "sha256:" + "0" * 64, "tools": {"echo": descriptor_hash(ECHO)}}
    manifest["agent"]["profiles"]["default"]["mcp_servers"] = [
        *({"name": name, "image": f"local/{name}", **server} for name in behaviours),
        {"name": "away", "image": "local/normal", "egress": ["example.com"], **server},
    ]
    _commit_manifest(real_cli, manifest)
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


# The real hook, which answers too late or not at all when the arguments of the call say so.
FAULTY_HOOK = """import io, sys, time
from types import SimpleNamespace
from crossguard_harness import hook
data = sys.stdin.buffer.read()
if b"stop-first" in data:
    sys.exit(1)
sys.stdin = SimpleNamespace(buffer=io.BytesIO(data))
emit = hook._emit
def faulty(result):
    if b"too-late" in data:
        time.sleep(30)
    if b"stop-after" in data:
        sys.exit(1)
    return emit(result)
hook._emit = faulty
sys.exit(hook.main())
"""


@pytest.mark.integration
def test_a_hook_that_does_not_answer_blocks_the_call_and_is_no_refusal(
    real_cli: RealCli, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = Path(real_cli.home, "faulty_hook.py")
    script.write_text(FAULTY_HOOK, encoding="utf-8")
    registration = policy_session.hook_registration

    def faulty(python: str, session_dir: str) -> dict[str, object]:
        text = json.dumps(registration(python, session_dir))
        assert f'"-m", "{policy_session.HOOK_MODULE}"' in text
        return json.loads(text.replace(f'"-m", "{policy_session.HOOK_MODULE}"', f'"{script}"'))

    monkeypatch.setattr(policy_session, "hook_registration", faulty)
    monkeypatch.setattr(policy_session, "HOOK_TIMEOUT_SECONDS", 4)
    where = ("--profile", "default", "--workspace", real_cli.workspace)
    assert real_cli.harness("init", *where) == EXIT_OK, real_cli.err.getvalue()
    names = ["too-late", "stop-after", "stop-first", "fine"]
    rows: list[tuple[str, dict[str, object]]] = []
    for name in names:
        rows.append(("Bash", {"command": f"echo x > {name}", "description": "test"}))
    rows.append(("Read", {"file_path": f"{real_cli.workspace}/README.md", "limit": "stop-after"}))
    calls = Path(real_cli.home, "calls.jsonl")
    lines = [json.dumps({"tool_name": name, "tool_input": given}) for name, given in rows]
    calls.write_text("\n".join(lines), encoding="utf-8")
    assert real_cli.harness("replay", *where, "--calls", str(calls)) == EXIT_OK
    *played, last = [json.loads(line) for line in real_cli.out.getvalue().splitlines()]
    assert [(row["outcome"], row["by"], row["decision"]) for row in played] == [
        ("harness_error", None, "allow"),
        ("harness_error", None, "allow"),
        ("harness_error", None, None),
        ("started", None, "allow"),
        ("refused", "agent", None),
    ]
    assert [os.path.exists(os.path.join(real_cli.workspace, name)) for name in names] == [
        False,
        False,
        False,
        True,
    ]
    assert last["session"]["harness_errors"] == 3
    session = last["session"]["session"]
    assert real_cli.harness("decisions", "--session", session) == EXIT_OK
    shown = [json.loads(line) for line in real_cli.out.getvalue().splitlines()]
    assert [row["rule_id"] for row in shown if row["log"] == "hook"] == ["hook.no_answer"] * 2
