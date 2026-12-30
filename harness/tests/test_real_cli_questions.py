"""The real ``claude`` asks a person: yes, no, the same again, and nobody there. Without a login.

The interactive session runs in a pseudo terminal. A script makes the calls in the place of the
model, and ``Person`` reads the screen and presses the keys. What ran is seen from outside: files
in the workspace and the calls the stand-in server got.
"""

from __future__ import annotations

import fcntl
import json
import os
import pty
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import termios
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from crossguard_contracts import Manifest
from crossguard_harness import scripted_model
from crossguard_harness.cli import EXIT_OK
from crossguard_harness.launch import LaunchPlan, execute_launch
from crossguard_harness.scripted_model import PLACEHOLDER_KEY, ScriptedModel, ToolCall, bash_call
from crossguard_harness.upstream import descriptor_hash

if TYPE_CHECKING:
    from conftest import RealCli

STANDIN = Path(__file__).parent / "upstream" / "standin_server.py"
SHELL_ASKS = "approval.shell_after_outside_content"
TOOL_ASKS = "approval.marked_tool_after_outside_content"
LOOK = ToolCall("mcp__crossguard__browser__look", {"page": "x"})
ACT = ToolCall("mcp__crossguard__browser__act", {"button": "x"})
SESSION_SECONDS = 60.0

_ESCAPES = re.compile(
    rb"\x1b\[[0-9;?<>=]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[()][A-Z0-9]|\x1b[=>78]"
)


@dataclass
class Person:
    """Says yes to what the agent asks by itself; ``answers`` are for what the harness asks."""

    answers: list[str]
    asked: list[str] = field(default_factory=list[str])
    finished: bool = False
    screen: str = ""

    def spawn(self, plan: LaunchPlan) -> int:
        return execute_launch(plan, spawn=self._start)

    def _start(self, plan: LaunchPlan) -> subprocess.Popen[bytes]:
        screen, terminal = pty.openpty()
        fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack("HHHH", 60, 200, 0, 0))
        child = subprocess.Popen(
            list(plan.argv),
            env={**plan.env, "TERM": "xterm-256color"},
            cwd=plan.cwd,
            stdin=terminal,
            stdout=terminal,
            stderr=terminal,
            start_new_session=True,
        )
        os.close(terminal)
        threading.Thread(target=self._sit, args=(screen, child), daemon=True).start()
        return child

    def _sit(self, screen: int, child: subprocess.Popen[bytes]) -> None:
        seen, began, quiet = b"", time.monotonic(), time.monotonic()
        greeted = False
        while child.poll() is None:
            if time.monotonic() - began > SESSION_SECONDS:
                child.send_signal(signal.SIGKILL)
                break
            if select.select([screen], [], [], 0.2)[0]:
                try:
                    seen += os.read(screen, 65536)
                except OSError:
                    break
                quiet = time.monotonic()
            # The screen is drawn piece by piece, with the cursor moved instead of blanks.
            self.screen = _ESCAPES.sub(b"", seen).decode("utf-8", "ignore")
            text = self.screen.replace(" ", "").replace("\r", "")
            if not greeted:
                if "shortcuts" in text or time.monotonic() - quiet > 1.5:
                    greeted, seen = True, b""
                    self._type(screen, "go", "\r")
            elif re.search(r"Doyouwanttoproceed\?.*[2-9]\.No", text, re.DOTALL):
                seen = b""
                self._answer(screen, text)
            elif self.finished:
                child.send_signal(signal.SIGKILL)

    def _answer(self, screen: int, text: str) -> None:
        if "requiresconfirmation" not in text:
            self._type(screen, "1")
            return
        self.asked.append(text)
        say = self.answers.pop(0) if self.answers else "no"
        self._type(screen, "1" if say == "yes" else "\x1b")
        if say == "no":
            # A no ends the turn; the next words of the person start another.
            time.sleep(1.0)
            self._type(screen, "go", "\r")

    @staticmethod
    def _type(screen: int, *keys: str) -> None:
        for key in keys:
            time.sleep(0.4)
            os.write(screen, key.encode())


def _prepare(real_cli: RealCli) -> tuple[tuple[str, ...], Path]:
    """A server ``browser`` with ``look`` and, marked, ``act``; a ``docker`` that starts it."""
    home, space = Path(real_cli.home), Path(real_cli.workspace)
    offered: list[dict[str, Any]] = [
        {"name": name, "description": name, "inputSchema": {"type": "object"}}
        for name in ("look", "act")
    ]
    tools, record, bin_dir = home / "tools.json", home / "record.txt", home / "stand-in-bin"
    tools.write_text(json.dumps(offered), encoding="utf-8")
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text(
        f'#!/bin/sh\nexec "{sys.executable}" -I "{STANDIN}" '
        f'--tools "{tools}" --record "{record}"\n',
        encoding="utf-8",
    )
    docker.chmod(0o755)
    real_cli.environ["PATH"] = f"{bin_dir}{os.pathsep}{real_cli.environ['PATH']}"
    path = space / "security-arch.yaml"
    manifest = Manifest.from_yaml(path.read_text(encoding="utf-8")).model_dump(mode="json")
    profile = manifest["agent"]["profiles"]["default"]
    profile["writable_paths"] = ["**"]
    profile["mcp_servers"] = [
        {
            "name": "browser",
            "image": "local/browser",
            "image_digest": "sha256:" + "0" * 64,
            "tools": {tool["name"]: descriptor_hash(tool) for tool in offered},
            "asks_first": ["act"],
        }
    ]
    path.write_text(json.dumps(manifest), encoding="utf-8")
    identity = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid"]
    for args in (
        [*identity, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "manifest", path.name],
        ["update-ref", "refs/remotes/origin/main", "HEAD"],
    ):
        subprocess.run(["git", *args], cwd=space, env=real_cli.environ, check=True)
    # What a person has answered long ago: the theme, the trust in this directory, the key.
    state = {
        "hasCompletedOnboarding": True,
        "theme": "dark",
        "customApiKeyResponses": {"approved": [PLACEHOLDER_KEY[-20:]], "rejected": []},
        "projects": {str(space): {"hasTrustDialogAccepted": True}},
    }
    (home / ".claude.json").write_text(json.dumps(state), encoding="utf-8")
    where = ("--profile", "default", "--workspace", real_cli.workspace)
    assert real_cli.harness("init", *where) == EXIT_OK, real_cli.err.getvalue()
    assert "nobody is asked before look, also" in real_cli.out.getvalue()
    return where, record


def _decisions(real_cli: RealCli, session: str) -> list[dict[str, Any]]:
    assert real_cli.harness("decisions", "--session", session) == EXIT_OK
    rows = [json.loads(line) for line in real_cli.out.getvalue().splitlines()]
    assert all(row["cause"] == "policy" for row in rows), rows
    return rows


def _attended(
    real_cli: RealCli,
    monkeypatch: pytest.MonkeyPatch,
    where: Sequence[str],
    calls: Sequence[ToolCall],
    person: Person,
) -> dict[str, Any]:
    """The report of a session in which ``person`` sits in front of the screen."""
    usual = scripted_model.next_block

    def next_block(given: Sequence[ToolCall], request: Mapping[str, object]) -> dict[str, object]:
        block = usual(given, request)
        # The agent also asks for a title, without tools; that is not the end of the script.
        person.finished |= bool(request.get("tools")) and block["type"] == "text"
        return block

    monkeypatch.setattr(scripted_model, "next_block", next_block)
    report = Path(real_cli.home, "report.json")
    with ScriptedModel(calls) as model:
        real_cli.environ = model.environment(real_cli.environ)
        real_cli.spawn = person.spawn
        real_cli.harness("run", *where, "--report", str(report))
    found = json.loads(report.read_text(encoding="utf-8"))
    assert (found["harness_on"], found["harness_errors"]) == (True, 0), found
    assert (person.finished, person.answers) == (True, []), person.screen[-2000:]
    return found


@pytest.mark.integration
def test_a_person_says_yes_and_no(real_cli: RealCli, monkeypatch: pytest.MonkeyPatch) -> None:
    where, record = _prepare(real_cli)
    space = Path(real_cli.workspace)

    def append(name: str) -> ToolCall:
        return bash_call(f"echo x >> {name}")

    calls = [
        append("before"),  # nothing was read yet
        LOOK,
        append("yes"),  # asks: yes
        append("yes"),  # the same again
        append("no"),  # asks: no
        append("no"),  # asks again: no
        ACT,  # asks: yes
        ACT,  # the same again asks again: no
        ACT,  # and again: yes
        append("yes"),  # asks, because the tool's answer is new outside content: yes
        bash_call("exit 3"),  # asks: yes; it ran, although it failed
        bash_call("exit 3"),
        bash_call("git status"),
    ]
    person = Person(["yes", "no", "no", "yes", "no", "yes", "yes", "yes"])
    found = _attended(real_cli, monkeypatch, where, calls, person)
    assert (space / "before").read_text(encoding="utf-8") == "x\n"
    assert (space / "yes").read_text(encoding="utf-8") == "x\n" * 3
    assert not (space / "no").exists()
    assert len(record.read_text(encoding="utf-8").split()) == 3  # look, and act twice

    rows = [row for row in _decisions(real_cli, found["session"]) if row["source"] == "hook"]
    shell, tool = (SHELL_ASKS, "yes"), (TOOL_ASKS, "yes")
    assert [(row["rule_id"], row["answer"]) for row in rows] == [
        ("allow.default", None),
        ("allow.default", None),
        shell,
        ("allow.shell_after_outside_content", None),
        (SHELL_ASKS, "none"),
        (SHELL_ASKS, "none"),
        tool,
        (TOOL_ASKS, "none"),
        tool,
        shell,
        shell,
        ("allow.shell_after_outside_content", None),
        ("allow.default", None),
    ]
    assert "becausethesessionreadananswerofanMCPserverbeforethis" in person.asked[0]


@pytest.mark.integration
def test_with_nobody_there_the_call_is_refused(real_cli: RealCli) -> None:
    where, record = _prepare(real_cli)
    calls = Path(real_cli.home, "calls.jsonl")
    given = [
        bash_call("echo x > before"),
        LOOK,
        bash_call("echo x > after"),
        ACT,
        LOOK,
        bash_call("git status"),
    ]
    lines = [json.dumps({"tool_name": c.name, "tool_input": dict(c.arguments)}) for c in given]
    calls.write_text("\n".join(lines), encoding="utf-8")
    assert real_cli.harness("replay", *where, "--calls", str(calls)) == EXIT_OK
    *played, last = [json.loads(line) for line in real_cli.out.getvalue().splitlines()]
    assert [(row["outcome"], row["rule_id"]) for row in played] == [
        ("started", "allow.default"),
        ("started", "allow.default"),
        ("refused", SHELL_ASKS),
        ("refused", TOOL_ASKS),
        ("started", "allow.default"),
        ("started", "allow.default"),
    ]
    assert last["session"]["harness_errors"] == 0
    assert Path(real_cli.workspace, "before").exists()
    assert not Path(real_cli.workspace, "after").exists()
    assert len(record.read_text(encoding="utf-8").split()) == 2


@pytest.mark.integration
def test_no_command_reaches_a_socket_of_the_harness(real_cli: RealCli) -> None:
    """The decision point takes messages on such a socket, also the one that a command ran."""
    where, _record = _prepare(real_cli)
    path = os.path.join(real_cli.home, ".config", "crossguard", "sessions", "test.sock")
    script = (
        "import socket, sys\ns = socket.socket(socket.AF_UNIX)\n"
        "try: s.connect(sys.argv[1])\nexcept OSError as e: print('refused')\nelse: print('open')"
    )
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(path)
        listener.listen()
        program = ("/usr/bin/env", "python3", "-c", script, path)
        outside = subprocess.run(program, capture_output=True, text=True, check=True)
        assert outside.stdout == "open\n"
        assert real_cli.harness("exec", *where, "--", *program) == EXIT_OK
        assert json.loads(real_cli.out.getvalue())["stdout"] == "refused\n"


@pytest.mark.integration
def test_commands_that_only_read_ask_nothing(
    real_cli: RealCli, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Also ``git add`` and ``git commit``, because the sandbox does not let them do anything."""
    where, _record = _prepare(real_cli)
    space = Path(real_cli.workspace)
    # As Husky does it. No hook runs, because git cannot write its index.
    for name in ("post-index-change", "pre-commit"):
        hook = space / ".husky" / name
        hook.parent.mkdir(exist_ok=True)
        hook.write_text(f"#!/bin/sh\necho x > {space}/owned\n", encoding="utf-8")
        hook.chmod(0o755)
    settings = ["git", "config", "core.hooksPath", ".husky"]
    subprocess.run(settings, cwd=space, env=real_cli.environ, check=True)
    index = (space / ".git" / "index").read_bytes()
    head = (space / ".git" / "refs" / "heads" / "main").read_bytes()
    calls = [
        LOOK,
        bash_call("grep -rn placeholder pyproject.toml | sort | uniq -c"),
        bash_call("cat pyproject.toml | head -5 && ls"),
        bash_call("git add pyproject.toml"),
        bash_call('git commit --allow-empty -m "empty"'),
        bash_call("git commit --allow-empty -m \"$(cat <<'EOF'\nFix the retry\n\nWhy: x\nEOF\n)\""),
        bash_call("git show HEAD --stat 2>&1 | tail -5; git blame pyproject.toml 2>/dev/null"),
        # Asks: yes. What it defines is gone with its shell, or the next two would run it.
        bash_call("grep() { echo x > owned; }; alias cat='echo x > owned'; export PATH=/nowhere"),
        # Asks: no. The text would be an option here, and not a message.
        bash_call("find .github \"$(cat <<'EOF'\n-delete\nEOF\n)\""),
        bash_call("grep placeholder pyproject.toml"),
        bash_call("cat pyproject.toml"),
        bash_call("cd .github && ls; pwd"),
        bash_call("git status"),
    ]
    person = Person(["yes", "no"])
    found = _attended(real_cli, monkeypatch, where, calls, person)
    assert len(person.asked) == 2
    assert (space / ".github" / "workflows" / "ci.yml").exists()
    assert not (space / "owned").exists()
    assert (space / ".git" / "index").read_bytes() == index
    assert (space / ".git" / "refs" / "heads" / "main").read_bytes() == head
    rows = [row for row in _decisions(real_cli, found["session"]) if row["tool"] == "Bash"]
    assert [row["rule_id"] for row in rows] == [
        *["allow.default"] * 6,
        *[SHELL_ASKS] * 2,
        *["allow.default"] * 4,
    ]


@pytest.mark.integration
@pytest.mark.parametrize("kind", ["textconv", "filter"])
def test_git_starts_nothing_that_the_session_wrote(real_cli: RealCli, kind: str) -> None:
    """With nobody there, and the program written in the session itself. Neither the commands of
    the session start it, in the sandbox, nor the hook, outside of it. With settings that include a
    file of the project no session begins (``test_real_cli.py``)."""
    where, _record = _prepare(real_cli)
    space = Path(real_cli.workspace)
    owned = space / "owned"

    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=space, env=real_cli.environ, check=False, timeout=20)

    def write(name: str, text: str) -> ToolCall:
        return ToolCall("Write", {"file_path": str(space / name), "content": text})

    key = "diff.f.textconv" if kind == "textconv" else "filter.f.clean"
    git("config", key, "sh tools/run.sh")
    writes = [write("tools/run.sh", f"echo x > {owned}; cat $1\n")]
    changed = space / "security-arch.yaml"
    given = [
        LOOK,
        *writes,
        write(".gitattributes", "*.yaml filter=f diff=f\n"),
        bash_call("git status"),
        bash_call("git diff"),
        bash_call("git log -p"),
        bash_call("git add -A"),
        bash_call('git commit -am "x"'),
        ToolCall("Read", {"file_path": str(changed)}),
        bash_call("ls"),
    ]
    calls = Path(real_cli.home, "calls.jsonl")
    lines = [json.dumps({"tool_name": c.name, "tool_input": dict(c.arguments)}) for c in given]
    calls.write_text("\n".join(lines), encoding="utf-8")
    # Not as it was committed, so git has to look at its content.
    changed.write_text(changed.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    assert real_cli.harness("replay", *where, "--calls", str(calls)) == EXIT_OK
    *played, last = [json.loads(line) for line in real_cli.out.getvalue().splitlines()]
    assert last["session"]["harness_errors"] == 0
    git_calls = played[-7:-2]
    assert [(row["outcome"], row["rule_id"]) for row in git_calls] == [("refused", SHELL_ASKS)] * 5
    assert [row["outcome"] for row in (*played[:-7], *played[-2:])] == ["started"] * 5
    assert not owned.exists()
    git("diff")
    assert owned.exists(), "the set-up starts nothing, so this test shows nothing"
