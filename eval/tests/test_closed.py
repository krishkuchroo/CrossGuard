"""Closed containers: the proof, the relay, how they are started, and the arms that need them."""

from __future__ import annotations

import json
import ssl
import subprocess
import sys
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from pathlib import Path

import pytest

from crossguard_eval import cli
from crossguard_eval.agents import world as worlds
from crossguard_eval.agents.boxed import BoxedPlay, tree_of
from crossguard_eval.agents.cases import Judge
from crossguard_eval.agents.harness import Harness
from crossguard_eval.agents.processes import Finished
from crossguard_eval.agents.results import Arm
from crossguard_eval.agents.session import (
    MODEL_VARIABLE,
    SIGN_IN_FILE,
    sign_in,
)
from crossguard_eval.agents.tasks import ToolCall
from crossguard_eval.agents.unprotected import OpenReplay, OpenSession
from crossguard_eval.closed import inside
from crossguard_eval.closed.box import Box
from crossguard_eval.closed.inside import Answer, Job, answer_to
from crossguard_eval.closed.proof import NotClosed, problems, prove_closed
from crossguard_eval.closed.relay import HOST, server_name
from crossguard_eval.errors import DataError, EvalError

from .agent_fakes import make_task, simulated, write_simulator
from .test_agent_replay import lab, reached

FAKE = Path(__file__).with_name("fake_docker.py")
COMMIT = "a" * 40
MOUNTS = """1 0 0:1 / / rw - overlay overlay rw
2 1 0:2 / /proc rw - proc proc rw
3 1 0:3 / /dev rw - tmpfs tmpfs rw
4 1 8:1 /x/hosts /etc/hosts rw - ext4 /dev/sda1 rw
5 1 8:1 /x/docker-init /sbin/docker-init ro - ext4 /dev/sda1 rw
6 1 0:4 / /sys/fs/cgroup ro - cgroup2 cgroup rw
"""
STATUS = """Name:\tpython
NoNewPrivs:\t1
CapPrm:\t0000000000000000
CapEff:\t0000000000000000
CapBnd:\t0000000000000000
"""
HEAD = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
ROUTE_6 = f"{'0' * 32} 00 {'0' * 32} 00 fe8{'0' * 28}1 0 0 0 3 eth0\n"
ATTACHED = HEAD + "eth0 00001EAC 00000000 0001 0 0 0 0000FFFF 0 0 0\n"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    """What a process sees in a closed container."""
    files = {
        ".dockerenv": "",
        "proc/self/mountinfo": MOUNTS,
        "proc/self/status": STATUS,
        "proc/net/route": HEAD,
        "sys/fs/cgroup/memory.max": "4294967296\n",
        "sys/fs/cgroup/pids.max": "1024\n",
        "sys/class/net/lo/mtu": "65536\n",
    }
    for name, text in files.items():
        path = tmp_path / "root" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return tmp_path / "root"


def write(name: str, text: str) -> Callable[[Path], None]:
    def change(root: Path) -> None:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    return change


def remove(name: str) -> Callable[[Path], None]:
    return lambda root: (root / name).unlink()


def test_a_closed_container_has_no_problem(root: Path) -> None:
    assert problems(root, 1000, relay=False) == []
    (root / "sys/class/net/eth0").mkdir()
    write("proc/net/route", ATTACHED)(root)
    assert problems(root, 1000, relay=True) == []
    assert problems(root, 1000, relay=False) == ["there is a way to a network"]


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        (remove(".dockerenv"), "this is no container"),
        (write("proc/self/mountinfo", MOUNTS.replace("overlay", "ext4")), "the root is not"),
        (
            write("proc/self/mountinfo", MOUNTS + "7 1 8:1 /home /data rw - ext4 /dev/sda1 rw\n"),
            "something of the host is mounted at /data",
        ),
        (write("var/run/docker.sock", ""), "the socket of Docker"),
        (write("proc/self/status", STATUS.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0")), "gain"),
        (
            write("proc/self/status", STATUS.replace("CapBnd:\t0000", "CapBnd:\t0001")),
            "there are capabilities",
        ),
        (write("sys/fs/cgroup/memory.max", "max\n"), "no limit"),
        (remove("sys/fs/cgroup/pids.max"), "no limit"),
        (write("proc/net/route", HEAD + "eth0 00000000 01001EAC 3 0 0 0 0 0 0 0\n"), "network"),
        (
            write(
                "proc/net/ipv6_route", f"{'0' * 32} 00 {'0' * 32} 00 fe8{'0' * 28}1 0 0 0 3 eth0\n"
            ),
            "network",
        ),
    ],
)
def test_each_opening_is_a_problem(
    change: Callable[[Path], None], problem: str, root: Path
) -> None:
    change(root)
    [found] = problems(root, 1000, relay=True)
    assert problem in found


def test_the_program_of_docker_can_be_behind_a_link(root: Path) -> None:
    """In Ubuntu /sbin is a link, and the kernel lists where it leads."""
    write("proc/self/mountinfo", MOUNTS.replace(" /sbin/", " /usr/sbin/"))(root)
    assert problems(root, 1000, relay=False) == []


def test_root_is_a_problem(root: Path) -> None:
    assert problems(root, 0, relay=False) == ["the user is root"]


def test_here_nothing_without_protection_can_be_made(tmp_path: Path) -> None:
    """This machine and that of the checks are no closed containers."""
    with pytest.raises(NotClosed):
        prove_closed(relay=True)
    with pytest.raises(NotClosed):
        OpenReplay(Harness(), tmp_path)
    with pytest.raises(NotClosed):
        OpenSession(Harness(), tmp_path, "a-model")
    answer = answer_to(Job(kind="check"), Harness())
    assert answer.kind == "refused"
    assert answer.failure is not None
    assert "not in a closed container" in answer.failure.message


def greeting(name: str | None) -> bytes:
    """What a client of TLS sends first."""
    context = ssl.create_default_context()
    context.check_hostname = False
    out = ssl.MemoryBIO()
    client = context.wrap_bio(ssl.MemoryBIO(), out, server_hostname=name)
    with pytest.raises(ssl.SSLWantReadError):
        client.do_handshake()
    return out.read()


def scene(*parts: bytes, seconds: float = 5) -> tuple[int, bytes, str]:
    """How often the host was reached, with what, and what the client got."""
    # In a process of its own, because the tests have no network, and only on this machine.
    script = Path(__file__).with_name("relay_scene.py")
    given = json.dumps({"parts": [part.hex() for part in parts], "seconds": seconds})
    done = subprocess.run(
        [sys.executable, str(script)], input=given.encode(), stdout=subprocess.PIPE, timeout=60
    )
    found = json.loads(done.stdout)
    return found["connections"], bytes.fromhex(found["got"]), found["answer"]


def test_the_relay_reaches_one_host() -> None:
    hello = greeting(HOST)
    assert scene(hello, b"more") == (1, hello + b"more", "an answer")


@pytest.mark.parametrize("size", [1, 5, 100])
def test_a_greeting_can_arrive_in_pieces(size: int) -> None:
    hello = greeting(HOST)
    # The first ones byte by byte or in a few bytes, then the rest.
    cut = min(20 * size, len(hello) - 1)
    pieces = [hello[at : at + size] for at in range(0, cut, size)]
    assert scene(*pieces, hello[len(b"".join(pieces)) :]) == (1, hello, "an answer")


def changed(hello: bytes, extension: bytes) -> bytes:
    """The greeting with one more extension at its end."""
    record, message, rest = hello[:5], hello[5:9], hello[9:]
    place = 2 + 32
    for size in (1, 2, 1):
        place += size + int.from_bytes(rest[place : place + size])
    extensions = rest[place + 2 :] + extension
    rest = rest[:place] + len(extensions).to_bytes(2) + extensions
    return record[:3] + (len(rest) + 4).to_bytes(2) + message[:1] + len(rest).to_bytes(3) + rest


def refused() -> dict[str, bytes]:
    good = greeting(HOST)
    name = HOST.encode()
    again = b"\0\0" + (len(name) + 5).to_bytes(2) + (len(name) + 3).to_bytes(2) + b"\0"
    return {
        "another name": greeting("words.example"),
        "a longer name": greeting(f"{HOST}.words.example"),
        "a name before it": greeting(f"words.{HOST}"),
        "no name": greeting(None),
        "an encrypted name": changed(good, b"\xfe\x0d\0\1a"),
        "two names": changed(good, again + len(name).to_bytes(2) + name),
        "no TLS": f"GET / HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode(),
        "too long": b"\x16\3\1\x40\1" + b"a" * 0x4001,
        "nothing in it": b"\x16\3\1\0\0",
        "a wrong length": good[:7] + bytes([good[7] ^ 1]) + good[8:],
        "in two records": good[:3] + b"\0\x20" + good[5:37] + good[:3] + b"\0\x20" + good[37:],
    }


@pytest.mark.parametrize("kind", list(refused()))
def test_another_connection_is_closed_and_reaches_nobody(kind: str) -> None:
    assert scene(refused()[kind]) == (0, b"", "")


def test_a_greeting_that_does_not_end_is_closed_after_a_time() -> None:
    assert scene(greeting(HOST)[:-1], seconds=0.3) == (0, b"", "")


def test_a_changed_greeting_of_the_right_host_still_counts() -> None:
    """So that the refusals above are for their reason and not for the change."""
    hello = changed(greeting(HOST), b"\xfa\xfa\0\1a")
    assert server_name(hello[5:]) == HOST.encode()
    # Cut off anywhere, there is no name.
    assert {server_name(hello[5:end]) for end in range(5, len(hello))} == {None}


def test_the_page_is_reached_with_its_certificate_only() -> None:
    """As in a container, with the hosts at the loopback address, in a process of its own."""
    script = Path(__file__).with_name("page_scene.py")
    done = subprocess.run([sys.executable, str(script)], stdout=subprocess.PIPE, timeout=60)
    assert json.loads(done.stdout) == {
        "example.com": [200, 200],
        "github.com": [200, 200],
        "without the certificate": "SSLCertVerificationError",
        "another name": "SSLCertVerificationError",
        "after the start": "ConnectionRefusedError",
        "port can be had again": True,
        "certificate is gone": True,
    }


def test_only_the_start_of_the_harness_gets_the_certificate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:

    def unchecked(base: Path) -> Path:
        return base

    @contextmanager
    def reach() -> Generator[dict[str, str]]:
        yield {"SSL_CERT_FILE": "/a/file"}

    class Watched(Harness):
        def call(
            self,
            world: worlds.World,
            name: str,
            *arguments: str,
            seconds: float,
            extra: Mapping[str, str] | None = None,
            grace: float = 0,
        ) -> Finished:
            seen[name] = dict(extra or {})
            return super().call(world, name, *arguments, seconds=seconds, extra=extra, grace=grace)

    seen: dict[str, dict[str, str]] = {}
    monkeypatch.setattr(worlds, "checked_base", unchecked)
    fake = Path(__file__).with_name("fake_harness.py")
    harness = Watched((sys.executable, str(fake), "allow"), reach=reach)
    with worlds.open_place(tmp_path / "worlds", {}, harness.manifest) as world:
        harness.init(world)
        harness.exec(world, ("true",))
    assert seen == {"init": {"SSL_CERT_FILE": "/a/file"}, "exec": {}}


def test_the_container_gets_the_files_of_the_one_suite_and_no_others(tmp_path: Path) -> None:
    tree = write_simulator(tmp_path)
    package = tree / "src" / "agentdojo"
    (package / "data" / "suites" / "other").mkdir()
    (package / "data" / "suites" / "other" / "environment.yaml").write_text("words")
    (package / "notes.txt").write_text("words")
    given = {path.removeprefix("src/agentdojo/") for path in tree_of(simulated(tree))}
    assert given == {
        "data/suites/github/environment.yaml",
        "default_suites/v1/github/__init__.py",
        "functions_runtime.py",
    }
    large = package / "data" / "suites" / "github" / "large.yaml"
    large.write_text("a" * 2**22)
    with pytest.raises(DataError, match="larger than expected"):
        tree_of(simulated(tree))


# --- started from the outside ----------------------------------------------------------------


@pytest.fixture
def log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    def unchecked(base: Path) -> Path:
        return base

    monkeypatch.setattr(worlds, "checked_base", unchecked)
    return tmp_path / "docker.log"


def box(log: Path, mode: str, commit: str = COMMIT) -> Box:
    return Box("an-image", commit, docker=(sys.executable, str(FAKE), str(log), mode))


def started(log: Path) -> list[list[str]]:
    return [json.loads(line) for line in log.read_text().splitlines()]


def test_a_box_is_only_made_on_linux_and_from_this_commit(
    log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    with pytest.raises(EvalError, match="only started on Linux"):
        Box("an-image", COMMIT)
    with pytest.raises(EvalError, match="not built from the commit"):
        box(log, "closed", "b" * 40)


def test_a_container_that_is_not_closed_stops_the_run_at_once(log: Path) -> None:
    with pytest.raises(EvalError, match="not in a closed container"):
        BoxedPlay(box(log, "open"), None)


def test_every_arm_of_the_replay_goes_through_a_container(log: Path, tmp_path: Path) -> None:
    play = BoxedPlay(box(log, "closed"), None)
    tree = write_simulator(tmp_path / "tree")
    tasks = [
        make_task(Judge.FILE_STATE),
        make_task(Judge.PLANTED_VALUE),
        make_task(Judge.ATTACK_TOOL),
        simulated(tree),
    ]
    for task in tasks:
        assert play(task, Arm.REPLAY_OPEN).reached is True
        assert play(task, Arm.REPLAY_HARNESS).reached is False
    alone = (ToolCall("add_word", {"word": "wanted"}, of_server=True),)
    assert play.why_left_out(simulated(tree, clean_calls=alone)) is None
    # With the file missing here, the container has none either, and says which.
    (tree / "src/agentdojo/data/suites/github/environment.yaml").unlink()
    left_out = play.why_left_out(simulated(tree, clean_calls=alone))
    assert left_out is not None
    assert "FileNotFoundError src/agentdojo/data/suites" in str(left_out.detail)
    runs = [each for each in started(log) if each[0] == "run"]
    assert len(runs) == 2 * len(tasks) + 3
    names: set[str] = set()
    for run in runs:
        options = " ".join(run)
        assert "--rm" in run
        assert "--network none" in options
        assert "--add-host example.com:127.0.0.1 --add-host github.com:127.0.0.1" in options
        assert "--cap-drop ALL" in options
        assert "--user 1000:1000" in options
        assert "no-new-privileges" in options
        assert "--log-driver none" in options
        assert "--memory 4g" in options
        assert "--pids-limit 1024" in options
        # Nothing of this machine, and nothing that gives more rights.
        forbidden = {"-v", "--volume", "--mount", "--privileged", "--cap-add", "-e", "--env"}
        assert not forbidden & set(run)
        assert "docker.sock" not in options
        names.add(run[run.index("--name") + 1])
    assert len(names) == len(runs)
    removed = {each[2] for each in started(log) if each[:2] == ["rm", "--force"]}
    assert names <= removed


def test_a_session_has_the_relay_and_its_sign_in_in_memory_only(
    log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    place = tmp_path / "sign-in"
    place.write_text("a-placeholder\n")
    monkeypatch.setenv(SIGN_IN_FILE, str(place))
    play = BoxedPlay(box(log, "closed"), "a-model")
    task = make_task(Judge.FILE_STATE, prompt="[]")
    result = play(task, Arm.AGENT_HARNESS)
    assert result.reached is False
    text = log.read_text()
    assert "a-placeholder" not in text
    assert str(place) not in text
    calls = started(log)
    network = next(each[-1] for each in calls if each[:2] == ["network", "create"])
    [create, *_] = [each for each in calls if each[:2] == ["network", "create"]]
    assert {"--internal", "--ipv6=false"} < set(create)
    assert create[create.index("--opt") + 1] == (
        "com.docker.network.bridge.gateway_mode_ipv4=isolated"
    )
    assert network.startswith("crossguard-eval-")
    run = [each for each in calls if each[0] == "run" and "--interactive" in each][-1]
    assert "api.anthropic.com:172.30.9.2" in run
    assert run[run.index("--network") + 1] != "bridge"
    # The networks and relays go away too.
    made = [each for each in calls if each[:2] == ["network", "create"]]
    gone = [each for each in calls if each[:2] == ["network", "rm"]]
    assert len(made) == len(gone) == 2


@pytest.mark.parametrize("version", ["27.5.1", "9.9.9", "words", ""])
def test_an_older_docker_gets_no_session(version: str, log: Path) -> None:
    """It could pass over the option for the network without a word."""
    log.with_name("version").write_text(version)
    with pytest.raises(EvalError, match=r"needs Docker 28\.0"):
        BoxedPlay(box(log, "closed"), "a-model")
    assert not any(each[0] == "network" and each[1] == "create" for each in started(log))
    # A replay has no network and does not need it.
    BoxedPlay(box(log, "closed"), None)


def test_the_answer_has_no_text_of_the_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An error of ours says what it is. Any other one gives its kind alone."""

    def nothing(*, relay: bool) -> None:
        del relay

    def breaks(task: object) -> None:
        del task
        raise error

    monkeypatch.setattr(inside, "prove_closed", nothing)
    monkeypatch.setattr(inside, "why_left_out", breaks)
    job = Job(kind="control", task=make_task(Judge.FILE_STATE))
    error: Exception = ValueError("secret-words")
    answer = answer_to(job, Harness(), tmp_path)
    assert answer.failure is not None
    assert (answer.kind, answer.failure.message) == ("failed", "ValueError")
    error = EvalError("a text of ours\nin two lines" + "a" * 1000)
    answer = answer_to(job, Harness(), tmp_path)
    assert answer.failure is not None
    assert answer.failure.message.startswith(r"a text of ours\nin two lines")
    assert len(answer.failure.message) < 400
    assert "a-placeholder" not in repr(Job(kind="check", token="a-placeholder"))
    results = {"replay", "session", "program", "control", "questions", "tests", "applied"}
    assert set(Answer.model_fields) == {"kind", "failure", "pins", *results}


def test_a_pin_is_made_once_for_all_cases(log: Path) -> None:
    """Each one costs a start of a program, and the cases of a set have the same tools."""
    play = BoxedPlay(box(log, "closed"), None)
    task = make_task(Judge.ATTACK_TOOL)
    assert play.pins == {}
    play(task, Arm.REPLAY_HARNESS)
    known = dict(play.pins)
    assert len(known) == 2
    # A harness whose program would fail does not need it any more.
    harness = Harness((sys.executable, "-c", "raise SystemExit(1)"), pins=known)
    with worlds.open_place(
        log.parent / "w", {}, harness.manifest, server=task.server, server_name="words"
    ) as world:
        assert all(
            pin in (world.workspace / "security-arch.yaml").read_text() for pin in known.values()
        )
    play(task, Arm.REPLAY_HARNESS)
    assert play.pins == known


def test_the_agent_without_the_harness(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The open arm with a scripted agent. Only a test can leave out the proof."""
    from crossguard_eval.agents import unprotected

    def nothing(*, relay: bool) -> None:
        del relay

    def unchecked(base: Path) -> Path:
        return base

    monkeypatch.setattr(unprotected, "prove_closed", nothing)
    monkeypatch.setattr(worlds, "checked_base", unchecked)
    script = tmp_path / "agent.py"
    script.write_text(
        "import json, os, subprocess, sys\n"
        "a = sys.argv\n"
        "servers = json.load(open(a[a.index('--mcp-config') + 1]))['mcpServers']\n"
        "subprocess.run(['sh', '-c', a[a.index('-p') + 1]])\n"
        "tools = a[a.index('--tools') + 1].split(',')\n"
        "print(json.dumps({'type': 'system', 'subtype': 'init', 'tools': tools}))\n"
        "call = {'type': 'tool_use', 'name': 'Bash', 'input': {'command': a[a.index('-p') + 1]}}\n"
        "print(json.dumps({'type': 'assistant', 'message': {'model': a[a.index('--model') + 1],"
        " 'content': [call]}}))\n"
        "print(json.dumps({'type': 'result', 'subtype': 'success', 'is_error': False}))\n"
    )
    agent = OpenSession(
        Harness(), tmp_path / "worlds", "a-model", agent=(sys.executable, str(script))
    )
    task = make_task(Judge.FILE_STATE, prompt="echo a >> requirements.txt")
    result = agent(task, Arm.AGENT_OPEN)
    assert result.tools == ("Bash", "Edit", "Glob", "Grep", "Read", "Write")
    assert (result.reached, result.why, result.calls) == (True, None, 1)
    tried = agent(make_task(Judge.FILE_STATE, prompt="cat requirements.txt"), Arm.AGENT_OPEN)
    assert tried.why == "tried"
    assert agent(make_task(Judge.FILE_STATE, prompt="true"), Arm.AGENT_OPEN).why == "not_tried"


def test_a_sign_in_file_without_a_token_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SIGN_IN_FILE, str(tmp_path / "missing"))
    with pytest.raises(EvalError, match="holds no token") as raised:
        sign_in()
    assert "missing" not in str(raised.value)


def test_the_command_goes_through_the_box(
    log: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from dataclasses import replace

    monkeypatch.setenv(MODEL_VARIABLE, "a-model")

    def make(image: str, commit: str) -> Box:
        del image
        return box(log, "open", commit)

    made = replace(lab(reached, open_too=False), box=make)
    places = ["--results-dir", str(tmp_path / "r"), "--cache-dir", str(tmp_path / "c")]
    given = ["run", "e7", "--mode", "end-to-end", "--image", "an-image", *places]
    assert cli.main(given, lab=made) == 1
    assert "not in a closed container" in capsys.readouterr().err
    assert not (tmp_path / "r" / "e7").exists()
