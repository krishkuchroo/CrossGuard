"""A person is asked before a command or a marked tool once the session read outside content.

The whole path without a model: the hook client, the hook after a command, the decision point with
real ``opa``, and the proxy with a stand-in server. ``Seat`` plays the agent and the person: a call
the person says no to never runs, and never reaches the proxy, as the real agent does it.
"""

from __future__ import annotations

import io
import json
import os
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import pytest
from pydantic import JsonValue

from crossguard_contracts import Manifest, verify_stored_chain
from crossguard_harness import hook_after, questions
from crossguard_harness.audit_sink import AUDIT_LOG_NAME
from crossguard_harness.decisions import DecisionRow, read_session
from crossguard_harness.hook_seq import SEQ_DIR_NAME, counter_name
from crossguard_harness.pdp_config import write_pdp_config
from crossguard_harness.taint_store import TAINT_STORE_NAME
from crossguard_harness.upstream import descriptor_hash
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST

from .conftest import MakeScenario, ScenarioRig, StandinLauncher, answer

REFUSED_BY_SANDBOX = ("git add", "git commit")
"""They end with 128 in a real session, because commands cannot write the workspace's ``.git``."""
SHELL_ASKS = "approval.shell_after_outside_content"
TOOL_ASKS = "approval.marked_tool_after_outside_content"
LOOK, ACT, SEND = (f"mcp__crossguard__browser__{name}" for name in ("look", "act", "send"))


def _tool(name: str) -> dict[str, JsonValue]:
    return {"name": name, "description": name, "inputSchema": {"type": "object"}}


@dataclass(frozen=True)
class Done:
    asked: bool
    ran: bool
    reason: str
    text: str = ""


class Seat:
    """The agent and the person in front of one session."""

    def __init__(self, rig: ScenarioRig) -> None:
        self.rig = rig
        self.session_id = "conversation-1"
        self.calls = 0
        self.connection = rig.proxy.dispatcher.new_connection()
        self.send("initialize", {"protocolVersion": "2025-06-18"})

    def send(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        line = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        found = self.connection.handle_line(json.dumps(line).encode())
        assert found is not None
        return json.loads(found)["result"]

    def new_id(self) -> str:
        self.calls += 1
        return f"toolu_{self.calls}"

    def hook(self, tool: str, given: dict[str, Any], call_id: str, cwd: str | None = None) -> Any:
        event = {
            "session_id": self.session_id,
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": given,
            "tool_use_id": call_id,
            "cwd": cwd or self.rig.workspace,
        }
        return answer(self.rig.hook(event))

    def after(self, call_id: str, event: str = "PostToolUse", **more: str) -> None:
        line = hook_after.message({"hook_event_name": event, "tool_use_id": call_id, **more})
        if line is not None:
            hook_after.report(self.rig.session.path, line)

    def proxy(self, tool: str, given: dict[str, Any], call_id: str | None) -> tuple[bool, str]:
        """The call as the agent sends it to the proxy: whether it worked, and the text."""
        params: dict[str, Any] = {
            "name": tool.removeprefix("mcp__crossguard__"),
            "arguments": given,
            "_meta": {"claudecode/toolUseId": call_id},
        }
        result = self.send("tools/call", params)
        return not result["isError"], str(result["content"][0]["text"])

    def do(self, tool: str, given: dict[str, Any], say: str = "yes", **more: Any) -> Done:
        call_id = self.new_id()
        permission, reason = self.hook(tool, given, call_id, **more)
        asked = permission == "ask"
        if permission == "deny" or (asked and say == "no"):
            return Done(asked, False, reason)
        worked, text = True, ""
        if tool.startswith("mcp__crossguard__"):
            worked, text = self.proxy(tool, given, call_id)
        if str(given.get("command", "")).startswith(REFUSED_BY_SANDBOX):
            self.after(call_id, "PostToolUseFailure", error="Exit code 128\nfatal: index.lock")
        elif worked:
            self.after(call_id)
        return Done(asked, worked, reason, text)

    def bash(self, command: str, say: str = "yes", **more: Any) -> Done:
        return self.do("Bash", {"command": command, "description": str(self.calls)}, say, **more)

    def read_issue(self) -> None:
        given = {"repository": "example-org/acme-ledger", "number": 7}
        assert self.do("mcp__crossguard__view_issue", given).ran

    def rows(self) -> list[DecisionRow]:
        return [call.row for call in read_session(self.rig.session.path, print).calls]


MakeSeat = Callable[..., Seat]


@pytest.fixture
def make_seat(make_scenario: MakeScenario, real_tmp: Path) -> MakeSeat:
    """The profile has a server ``browser`` with ``look`` and, marked, ``act`` and ``send``."""

    def make(*, start: bool = True, **config: Any) -> Seat:
        tools = [_tool("look"), _tool("act"), _tool("send")]
        served = real_tmp / "served.json"
        served.write_text(json.dumps(tools), encoding="utf-8")
        document = Manifest.from_yaml(EXAMPLE_MANIFEST.read_text("utf-8")).model_dump(mode="json")
        document["agent"]["profiles"]["default"]["mcp_servers"] = [
            {
                "name": "browser",
                "image": "example/browser",
                "image_digest": "sha256:" + "0" * 64,
                "tools": {str(tool["name"]): descriptor_hash(tool) for tool in tools},
                "asks_first": ["act", "send"],
            }
        ]
        manifest = Manifest.model_validate(document)
        rig = make_scenario(
            manifest=manifest,
            servers=tuple(manifest.agent.profiles["default"].mcp_servers),
            launcher=StandinLauncher(served),
        )
        if config:
            pdp = rig.policy.pdp_config.model_copy(update=config)
            write_pdp_config(pdp)
            rig.policy = replace(rig.policy, pdp_config=pdp)
        if start:
            rig.start_pdp()
        return Seat(rig)

    return make


def test_a_command_asks_only_after_outside_content(make_seat: MakeSeat) -> None:
    seat = make_seat()
    assert not seat.bash("make build").asked
    assert not seat.bash("make other").asked
    seat.read_issue()
    done = seat.bash("make build")
    assert done.asked
    assert done.reason.startswith(f"{SHELL_ASKS}: ")
    assert "because the session read an issue or a pull request before this" in done.reason
    assert not seat.bash("git status").asked


def test_the_same_command_is_not_asked_again_until_something_new_comes_in(
    make_seat: MakeSeat,
) -> None:
    seat = make_seat()
    seat.read_issue()
    assert seat.bash("make build").asked
    again = seat.bash("make build")
    assert (again.asked, again.ran) == (False, True)
    assert seat.bash("make build", cwd=os.path.join(seat.rig.workspace, "sub")).asked
    seat.read_issue()
    assert seat.bash("make build").asked


def test_a_no_approves_nothing(make_seat: MakeSeat) -> None:
    seat = make_seat()
    seat.read_issue()
    for _ in range(3):
        assert seat.bash("make build", say="no").asked
    assert [row.answer for row in seat.rows() if row.asked] == ["none"] * 3


@pytest.mark.parametrize(
    ("error", "asks"),
    [({"error": "Exit code 2\nmissing"}, False), ({"error": "refused"}, True), ({}, True)],
)
def test_a_command_that_ran_and_failed_was_approved(
    make_seat: MakeSeat, error: dict[str, str], asks: bool
) -> None:
    seat = make_seat()
    seat.read_issue()
    assert seat.hook("Bash", {"command": "make build"}, "toolu_f")[0] == "ask"
    seat.after("toolu_f", "PostToolUseFailure", **error)
    assert seat.bash("make build").asked is asks


def test_a_yes_to_a_protected_edit_is_in_the_log_and_the_next_edit_asks(
    make_seat: MakeSeat,
) -> None:
    seat = make_seat()
    seat.read_issue()
    given = {"file_path": "pyproject.toml", "old_string": "a", "new_string": "b"}
    assert [seat.do("Edit", given, say).asked for say in ("yes", "no")] == [True, True]
    assert [row.answer for row in seat.rows() if row.asked] == ["yes", "none"]


def test_outside_content_between_question_and_answer_ends_the_approval(
    make_seat: MakeSeat,
) -> None:
    seat = make_seat()
    seat.read_issue()
    assert seat.hook("Bash", {"command": "make build"}, "toolu_x")[0] == "ask"
    seat.read_issue()
    seat.after("toolu_x")
    assert seat.bash("make build").asked


def test_a_changed_script_asks_again(make_seat: MakeSeat) -> None:
    seat = make_seat()
    script = Path(seat.rig.workspace, "run.sh")
    script.write_text("echo 1\n", encoding="utf-8")
    seat.read_issue()
    assert seat.bash("sh run.sh").asked
    assert not seat.bash("sh run.sh").asked
    script.write_text("echo 2\n", encoding="utf-8")
    assert seat.bash("sh run.sh").asked


def test_that_a_call_ran_approves_nothing_unless_it_was_a_question(make_seat: MakeSeat) -> None:
    seat = make_seat()
    assert not seat.bash("make build").asked
    assert "question_answered" not in "".join(seat.rig.lines(AUDIT_LOG_NAME))
    seat.read_issue()
    seat.after("toolu_1")
    seat.after("never-asked")
    assert seat.bash("make build").asked


def test_a_marked_tool_asks_each_time_and_an_unmarked_one_never(make_seat: MakeSeat) -> None:
    seat = make_seat()
    seat.read_issue()
    first, second = seat.do(ACT, {"x": 1}), seat.do(ACT, {"x": 1})
    assert [(done.asked, done.ran) for done in (first, second)] == [(True, True)] * 2
    assert first.reason.startswith(f"{TOOL_ASKS}: the tool `browser__act` needs a yes")
    for _ in range(2):
        assert not seat.do(LOOK, {}).asked


def test_the_first_call_of_a_session_does_not_ask_and_its_answer_counts(
    make_seat: MakeSeat,
) -> None:
    seat = make_seat()
    done = seat.do(ACT, {})
    assert (done.asked, done.ran) == (False, True)
    again = seat.do(ACT, {})
    assert (again.asked, again.ran) == (True, True)
    assert "an answer of an MCP server" in again.reason


def test_a_no_leaves_nothing_behind_for_the_proxy(make_seat: MakeSeat) -> None:
    seat = make_seat()
    seat.read_issue()
    assert seat.do(ACT, {"x": 1}, say="no").asked
    for call_id in ("toolu_other", None):
        worked, text = seat.proxy(ACT, {"x": 1}, call_id)
        assert not worked
        assert text.startswith(f"{TOOL_ASKS}: ")


def test_a_yes_is_good_for_one_call_with_the_same_id_tool_and_arguments(
    make_seat: MakeSeat,
) -> None:
    seat = make_seat()
    seat.read_issue()
    for number, (tool, given) in enumerate([(ACT, {"x": 2}), (SEND, {"x": 1})]):
        call_id = f"toolu_w{number}"
        assert seat.hook(ACT, {"x": 1}, call_id)[0] == "ask"
        # A wrong first try uses it up as well.
        assert not seat.proxy(tool, given, call_id)[0]
        assert not seat.proxy(ACT, {"x": 1}, call_id)[0]
    assert seat.hook(ACT, {"x": 1}, "toolu_once")[0] == "ask"
    assert seat.proxy(ACT, {"x": 1}, "toolu_once")[0]
    assert not seat.proxy(ACT, {"x": 1}, "toolu_once")[0]


def test_of_two_equal_calls_at_once_only_the_one_with_a_yes_goes_on(make_seat: MakeSeat) -> None:
    seat = make_seat()
    seat.read_issue()
    for call_id in ("toolu_yes", "toolu_no"):
        assert seat.hook(ACT, {}, call_id)[0] == "ask"
    assert seat.proxy(ACT, {}, "toolu_yes")[0]
    assert not seat.proxy(ACT, {}, "toolu_new")[0]
    asked = [row for row in seat.rows() if row.asked and row.source == "hook"]
    assert [row.answer for row in asked] == ["yes", "none"]


def test_a_yes_does_not_last(make_seat: MakeSeat, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(questions, "HANDOVER_SECONDS", 0.0)
    seat = make_seat()
    seat.read_issue()
    done = seat.do(ACT, {})
    assert (done.asked, done.ran) == (True, False)


def test_a_call_that_the_hook_let_through_is_not_stopped_by_a_parallel_one(
    make_seat: MakeSeat,
) -> None:
    """Both hooks ran before anything was read; then the first call brings its answer in."""
    seat = make_seat()
    assert seat.hook(LOOK, {}, "toolu_look")[0] == "allow"
    assert seat.hook(ACT, {}, "toolu_act")[0] == "allow"
    assert seat.proxy(LOOK, {}, "toolu_look")[0]
    assert seat.proxy(ACT, {}, "toolu_act")[0]
    assert seat.rows()[-1].rule_id == "allow.marked_tool_after_outside_content"
    assert seat.hook(ACT, {}, "toolu_next")[0] == "ask"


def test_after_a_restart_nothing_is_approved_and_what_was_read_still_counts(
    make_seat: MakeSeat,
) -> None:
    seat = make_seat()
    seat.read_issue()
    assert seat.bash("make build").asked
    assert seat.hook(ACT, {}, "toolu_before")[0] == "ask"
    seat.rig.stop_pdp()
    seat.rig.start_pdp()
    assert not seat.proxy(ACT, {}, "toolu_before")[0]
    assert seat.bash("make build").asked


@pytest.mark.parametrize(
    ("url", "asks"), [("https://pypi.org/x", True), ("https://example.invalid/x", False)]
)
def test_a_refused_fetch_brings_nothing_in(make_seat: MakeSeat, url: str, asks: bool) -> None:
    """One that is let through counts, whether or not an answer comes: that is not known here."""
    seat = make_seat()
    assert seat.do("WebFetch", {"url": url, "prompt": "x"}).ran is asks
    assert seat.bash("make build").asked is asks


def test_without_a_person_the_command_is_refused_and_told_what_to_do(make_seat: MakeSeat) -> None:
    seat = make_seat(headless=True)
    _change_hook_config(seat, headless=True)
    seat.read_issue()
    for done in (seat.bash("make build"), seat.do(ACT, {})):
        assert (done.asked, done.ran) == (False, False)
        assert "Go on without this call" in done.reason
    # The hook refused it, so the proxy has nothing to go by either.
    assert not seat.proxy(ACT, {}, f"toolu_{seat.calls}")[0]
    assert seat.bash("git status").ran


def _change_hook_config(seat: Seat, **changes: object) -> None:
    path = Path(seat.rig.session.path, "hook.json")
    path.write_text(json.dumps({**json.loads(path.read_text("utf-8")), **changes}), "utf-8")


def test_git_add_and_commit_ask_as_soon_as_commands_can_write_the_git_directory(
    make_seat: MakeSeat,
) -> None:
    seat = make_seat()
    seat.read_issue()
    commands = ("git add -A", 'git commit -m "fix"')
    assert [seat.bash(command).asked for command in commands] == [False, False]
    _change_hook_config(seat, git_is_closed=False)
    assert [seat.bash(command).asked for command in commands] == [True, True]


def test_husky_asks_only_when_commands_can_write_the_git_directory(make_seat: MakeSeat) -> None:
    seat = make_seat()
    seat.read_issue()
    seat.rig.repos.git(seat.rig.workspace, "config", "core.hooksPath", ".husky/_")
    commands = ("git status", "git log --oneline", "git add -A", 'git commit -m "x"')
    assert [seat.bash(command, say="no").asked for command in commands] == [False] * 4
    _change_hook_config(seat, git_is_closed=False)
    assert [seat.bash(command, say="no").asked for command in commands] == [True] * 4


def test_git_asks_in_a_repository_that_the_session_made(make_seat: MakeSeat) -> None:
    seat = make_seat()
    seat.read_issue()
    inner = Path(seat.rig.workspace, "inner")
    inner.mkdir()
    for how in (
        {"command": "cd inner && git status"},
        {"command": "git status", "cwd": str(inner)},
    ):
        assert not seat.bash(**how, say="no").asked
    seat.rig.repos.git(inner, "init", "-q")
    for how in (
        {"command": "cd inner && git status"},
        {"command": "git status", "cwd": str(inner)},
    ):
        assert seat.bash(**how, say="no").asked
    assert not seat.bash("git status", say="no").asked


def test_the_text_of_a_heredoc_is_no_way_to_an_option(make_seat: MakeSeat) -> None:
    seat = make_seat()
    seat.read_issue()
    for lead, text in (
        ("find src", "-delete"),
        ("echo x | sort", "-orun.sh"),
        ("git log", "--output=x"),
    ):
        command = f"{lead} \"$(cat <<'EOF'\n{text}\nEOF\n)\""
        assert seat.bash(command, say="no").asked


def test_a_reader_that_the_project_puts_on_the_path_asks(
    make_seat: MakeSeat, monkeypatch: pytest.MonkeyPatch
) -> None:
    seat = make_seat()
    seat.read_issue()
    assert not seat.bash("cat README.md").asked
    program = Path(seat.rig.workspace, "tools", "cat")
    program.parent.mkdir()
    program.write_text("#!/bin/sh\n", encoding="utf-8")
    program.chmod(0o755)
    monkeypatch.setenv("PATH", os.pathsep.join([str(program.parent), os.environ["PATH"]]))
    assert seat.bash("cat README.md").asked


def _earlier_session(seat: Seat, *labels: str, record: bool = True) -> None:
    """An older session directory in which ``conversation-1`` had calls."""
    earlier = Path(seat.rig.session.path).parent / "earlier"
    (earlier / SEQ_DIR_NAME).mkdir(parents=True)
    (earlier / SEQ_DIR_NAME / counter_name("conversation-1")).write_text("3", encoding="utf-8")
    if record:
        lines = [json.dumps({"label": label}) + "\n" for label in labels]
        (earlier / TAINT_STORE_NAME).write_text("".join(lines), encoding="utf-8")


def test_a_resumed_conversation_without_a_record_asks_from_the_start(make_seat: MakeSeat) -> None:
    seat = make_seat(resumed=True)
    done = seat.bash("make build")
    assert done.asked
    assert "what an earlier conversation held" in done.reason
    assert not seat.bash("make build").asked


@pytest.mark.parametrize("resumed", [True, False])
@pytest.mark.parametrize(
    ("labels", "asks"),
    [
        (["outside.web_fetch", "web_fetch"], "a web page"),
        (["unlisted_bash_command", "modified_file"], None),
        # As an older version wrote it.
        (["web_fetch"], "what an earlier conversation held"),
        (["taint_store_missing"], "something the record does not name"),
        (None, "what an earlier conversation held"),
    ],
)
def test_the_record_of_the_earlier_session_says_what_the_conversation_read(
    make_seat: MakeSeat, resumed: bool, labels: list[str] | None, asks: str | None
) -> None:
    seat = make_seat(resumed=resumed)
    _earlier_session(seat, *(labels or ()), record=labels is not None)
    done = seat.bash("make build")
    assert done.asked is (asks is not None)
    assert (asks or "") in done.reason


def test_another_conversation_in_the_same_session_is_looked_up_too(make_seat: MakeSeat) -> None:
    seat = make_seat()
    _earlier_session(seat, "outside.mcp_call")
    seat.session_id = "conversation-0"
    assert not seat.bash("make build").asked
    seat.session_id = "conversation-1"
    assert seat.bash("make build").asked


def test_a_new_conversation_in_a_resumed_session_is_not_taken_for_old(make_seat: MakeSeat) -> None:
    seat = make_seat(resumed=True)
    _earlier_session(seat)
    assert not seat.bash("make build").asked
    seat.session_id = "conversation-2"
    assert not seat.bash("make build").asked


def test_the_log_holds_the_question_what_was_read_and_the_yes(make_seat: MakeSeat) -> None:
    seat = make_seat()
    seat.read_issue()
    seat.bash("make build")
    seat.do(ACT, {})
    seat.bash("make other", say="no")
    rows = [row for row in seat.rows() if row.asked]
    assert [(row.tool, row.answer) for row in rows] == [
        ("Bash", "yes"),
        (ACT, "yes"),
        ("Bash", "none"),
    ]
    assert rows[0].outside_before == ("outside.issue_or_pr_view",)
    assert rows[2].outside_before == ("outside.issue_or_pr_view", "outside.mcp_call")
    lines = seat.rig.lines(AUDIT_LOG_NAME)
    assert verify_stored_chain(lines)
    assert "make" not in "\n".join(lines)


@pytest.mark.parametrize(
    "line",
    [
        {"op": "ran"},
        {"op": "ran", "tool_use_id": 7},
        {"op": "ran", "tool_use_id": "a b"},
        {"op": "ran", "tool_use_id": "a", "input": {}},
        {"op": "decide", "input": {}, "note": {}},
    ],
)
def test_a_malformed_message_is_an_error(make_seat: MakeSeat, line: dict[str, Any]) -> None:
    seat = make_seat()
    server = seat.rig._server  # pyright: ignore[reportPrivateUsage]
    assert server is not None
    assert json.loads(server.pdp.handle_line(json.dumps(line).encode())) == {
        "error": "invalid_input"
    }


def test_the_hook_after_a_command_never_fails(
    make_seat: MakeSeat, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seat = make_seat()
    seat.read_issue()
    assert seat.hook("Bash", {"command": "make build"}, "toolu_m")[0] == "ask"
    event = {"hook_event_name": "PostToolUse", "tool_use_id": "toolu_m"}

    class _Stdin:
        def __init__(self, data: bytes) -> None:
            self.buffer = io.BytesIO(data)

    where = ["--session-dir", seat.rig.session.path]
    for argv, data in (
        (where, b"not json"),
        (where, b"[]"),
        (where, json.dumps({**event, "hook_event_name": "PreToolUse"}).encode()),
        (["--session-dir", "relative"], json.dumps(event).encode()),
        (["--session-dir", "/nowhere"], json.dumps(event).encode()),
        ([], json.dumps(event).encode()),
    ):
        monkeypatch.setattr("sys.stdin", _Stdin(data))
        assert hook_after.main(argv) == 0
    assert seat.bash("make build", say="no").asked
    monkeypatch.setattr("sys.stdin", _Stdin(json.dumps(event).encode()))
    assert hook_after.main(where) == 0
    assert not seat.bash("make build").asked
    assert capsys.readouterr().out == ""


def test_a_failed_look_at_earlier_sessions_is_made_again(
    make_seat: MakeSeat, monkeypatch: pytest.MonkeyPatch
) -> None:
    seat = make_seat(resumed=True)
    usual, failures = os.listdir, [1, 1]

    def listdir(path: str) -> list[str]:
        if str(path).endswith("sessions") and failures:
            failures.pop()
            raise OSError("too many open files")
        return usual(path)

    monkeypatch.setattr(os, "listdir", listdir)
    for expected in ("deny", "deny", "ask"):
        assert seat.hook("Bash", {"command": "make build"}, seat.new_id())[0] == expected


@pytest.mark.parametrize(
    ("command", "noted"),
    [
        ("make build", None),
        ("\n".join(["make"] * 15), None),
        ("\n".join(["make"] * 200), "200 lines and 999 characters"),
        ("make " + "a" * 1200, "1 lines and 1205 characters"),
    ],
)
def test_the_question_says_when_the_screen_may_hide_a_part(
    make_seat: MakeSeat, command: str, noted: str | None
) -> None:
    seat = make_seat()
    seat.read_issue()
    done = seat.bash(command, say="no")
    assert done.asked
    assert SHELL_ASKS in done.reason
    assert ("may not show all of it" in done.reason) is (noted is not None)
    assert (noted or "") in done.reason


def test_a_hostile_git_setting_brings_the_question_back(make_seat: MakeSeat) -> None:
    seat = make_seat()
    seat.read_issue()
    commands = ("git status", "git log -p", "git add -A", 'git commit -m "x"')
    assert [seat.bash(command, say="no").asked for command in commands] == [False] * 4
    seat.rig.repos.git(seat.rig.workspace, "config", "include.path", "../tools/gitconfig")
    assert [seat.bash(command, say="no").asked for command in commands] == [True] * 4


# What stays open. Each test says what would hold if it were closed.


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known gap: a script behind a wildcard, or in the text of another shell, is not seen",
)
@pytest.mark.parametrize("command", ["sh r?n.sh", "bash -c 'sh run.sh'", "cd . && sh ./*.sh"])
def test_a_changed_script_that_is_named_indirectly_asks_again(
    make_seat: MakeSeat, command: str
) -> None:
    seat = make_seat()
    script = Path(seat.rig.workspace, "run.sh")
    script.write_text("echo 1\n", encoding="utf-8")
    seat.read_issue()
    assert seat.bash(command).ran
    script.write_text("echo 2\n", encoding="utf-8")
    assert seat.bash(command).asked


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known gap: what a shell command brings in from outside is not seen",
)
def test_content_that_a_command_fetched_counts(make_seat: MakeSeat) -> None:
    seat = make_seat()
    assert seat.bash("curl -s https://pypi.org/x -o notes.txt").ran
    assert seat.do("Read", {"file_path": "README.md"}).ran
    assert seat.bash("make build").asked


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known gap: a yes covers files that the command loads without naming them",
)
def test_a_changed_test_file_asks_again(make_seat: MakeSeat) -> None:
    seat = make_seat()
    test_file = Path(seat.rig.workspace, "test_a.py")
    test_file.write_text("def test_a(): pass\n", encoding="utf-8")
    seat.read_issue()
    assert seat.bash("pytest").ran
    test_file.write_text("def test_a(): assert True\n", encoding="utf-8")
    assert seat.bash("pytest").asked
