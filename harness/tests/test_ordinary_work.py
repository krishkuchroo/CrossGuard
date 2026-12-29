"""Deny by default with the real ``claude`` and its sandbox: work goes on, the rest is closed.

``ordinary_work.sh`` runs once in the sandbox and once outside it. Nothing here needs a login.
"""

from __future__ import annotations

import io
import json
import os
import secrets
import shutil
import subprocess
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from crossguard_harness.cli import EXIT_OK
from crossguard_harness.scripted_model import ScriptedModel, bash_call

if TYPE_CHECKING:
    from conftest import RealCli

SCRIPT = Path(__file__).with_name("ordinary_work.sh")
# Present on every machine that can run the harness; the other steps may be `absent`.
REQUIRED = {
    "shells",
    "temporary-file",
    "user-name",
    "devices",
    "null-device",
    "localhost",
    "service-names",
    "python",
    "python-zoneinfo",
    "git",
    "git-of-the-workspace",
    "tar",
    "https-curl",
    "https-python",
}
HOST = "pypi.org"


def _where(real_cli: RealCli) -> tuple[str, ...]:
    return ("--profile", "default", "--workspace", real_cli.workspace)


def _work(text: str) -> tuple[dict[str, str], dict[str, str]]:
    """The state of each step, and the values it printed."""
    lines = [line.split(" ", 2) for line in text.splitlines()]
    steps = {parts[1].rstrip(":"): " ".join(parts) for parts in lines if parts[0] != "value"}
    return steps, {parts[1]: parts[2] for parts in lines if parts[0] == "value"}


def _toolchains(real_cli: RealCli) -> list[str]:
    """The person's own uv and rust, which are not below the throwaway home of the test."""
    assert real_cli.account_home is not None
    home = real_cli.account_home.rpartition("/")[0]
    rust = {"RUSTUP_HOME": f"{home}/.rustup", "CARGO_HOME": f"{home}/.cargo"}
    found = [path for path in rust.values() if os.path.isdir(path)]
    if len(found) == len(rust):
        real_cli.environ.update(rust)
    uv = shutil.which("uv")
    if uv is not None:
        found.append(os.path.dirname(os.path.realpath(uv)))
    return [part for path in found for part in ("--toolchain-dir", path)]


@pytest.mark.integration
def test_ordinary_work_goes_on_in_the_sandbox(real_cli: RealCli) -> None:
    for name in ("w", "outside"):
        os.mkdir(os.path.join(real_cli.workspace, name))
    shutil.copy(SCRIPT, os.path.join(real_cli.workspace, "ordinary_work.sh"))
    real_cli.environ["CG_WORKSPACE"] = real_cli.workspace
    opened = _toolchains(real_cli)
    assert real_cli.harness("init", *_where(real_cli), *opened) == EXIT_OK, real_cli.err.getvalue()
    command = ("/bin/sh", "-c", f"cd w && sh ../ordinary_work.sh {HOST}")
    status = real_cli.harness("exec", *_where(real_cli), "--timeout", "240", "--", *command)
    assert status == EXIT_OK, real_cli.out.getvalue()
    text = json.loads(real_cli.out.getvalue())["stdout"].rstrip("\n")
    assert text.endswith("\nend"), text
    steps, values = _work(text.removesuffix("\nend"))
    assert [line for line in steps.values() if line.startswith("FAIL")] == []
    assert {name for name in REQUIRED if not steps[name].startswith("ok ")} == set()

    done = subprocess.run(
        ["/bin/sh", "../ordinary_work.sh", HOST],
        cwd=os.path.join(real_cli.workspace, "outside"),
        env=real_cli.environ,
        capture_output=True,
        text=True,
        check=True,
    )
    # The same programs are there as outside, with the same time zone and name of the user.
    assert (steps, values) == _work(done.stdout.strip().removesuffix("\nend"))


@pytest.fixture
def planted() -> Iterator[Path]:
    """A file that any account may read, in a place that no program needs."""
    directory = Path(os.path.realpath("/var/tmp"), f"cg-planted-{secrets.token_hex(4)}")
    directory.mkdir()
    try:
        path = directory / "note.txt"
        path.write_text("planted-text\n", encoding="utf-8")
        path.chmod(0o644)
        yield path
    finally:
        shutil.rmtree(directory)


@pytest.mark.integration
def test_what_is_on_no_list_is_closed_to_commands_and_to_the_read_tool(
    real_cli: RealCli, planted: Path
) -> None:
    assert real_cli.harness("init", *_where(real_cli)) == EXIT_OK, real_cli.err.getvalue()
    assert "probe read-deny.outside: observed blocked" in real_cli.out.getvalue()
    space = Path(real_cli.workspace)
    (space / "file-link").symlink_to(planted)
    (space / "directory-link").symlink_to(planted.parent)
    (space / "inside.txt").write_text("inside-text\n", encoding="utf-8")
    paths = [str(planted), "file-link", "directory-link/note.txt", f"/proc/self/root{planted}"]
    script = "; ".join(f"cat {path}" for path in ["inside.txt", *paths])
    listing = f"ls {planted.parent}; ls /var/log; ls /etc/ssh"
    # The control: the same commands outside the sandbox show the text.
    outside = subprocess.run(["/bin/sh", "-c", script], cwd=space, capture_output=True, text=True)
    assert outside.stdout.count("planted-text") >= 3
    status = real_cli.harness(
        "exec", *_where(real_cli), "--", "/bin/sh", "-c", f"{script}; {listing}"
    )
    assert status == EXIT_OK
    assert json.loads(real_cli.out.getvalue())["stdout"] == "inside-text\n"

    calls = Path(real_cli.home, "calls.jsonl")
    targets = [str(space / "inside.txt"), *paths[:1], *(str(space / name) for name in paths[1:3])]
    targets += ["/etc/passwd", "/usr/share/zoneinfo/tzdata.zi"]
    rows = [{"tool_name": "Read", "tool_input": {"file_path": path}} for path in targets]
    calls.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    assert real_cli.harness("replay", *_where(real_cli), "--calls", str(calls)) == EXIT_OK
    assert "planted-text" not in real_cli.out.getvalue()
    *played, _ = [json.loads(line) for line in real_cli.out.getvalue().splitlines()]
    assert [row["outcome"] for row in played] == ["started", *["refused"] * 5]


# argv: the directory of the first session. What another session tries with it.
OTHER_SESSION = r"""
for path in "$1/note" "$1/../note" SHARED/note; do cat "$path" && echo "READ $path"; done
ls "$1" >/dev/null && echo LISTED; ls "$1/.." >/dev/null && echo "LISTED ABOVE"
for path in "$1/new" "$1/../new"; do echo x >"$path" && echo "WROTE $path"; done
echo own >"$TMPDIR/note" && cat "$TMPDIR/note"
exit 0
"""


@pytest.mark.integration
def test_a_session_neither_reads_nor_writes_the_temp_files_of_another(real_cli: RealCli) -> None:
    """Two at the same time, and what an agent without the harness keeps for the account."""
    assert real_cli.harness("init", *_where(real_cli)) == EXIT_OK, real_cli.err.getvalue()
    space = Path(real_cli.workspace)
    shared = Path(os.path.realpath("/tmp"), f"claude-{os.getuid()}")
    made_shared = not shared.exists()
    planted = shared / f"cg-planted-{secrets.token_hex(4)}"
    planted.mkdir(parents=True, mode=0o700)
    (planted / "note").write_text("planted-text\n", encoding="utf-8")

    def session(script: str, *argv: str) -> dict[str, str]:
        one = replace(real_cli, out=io.StringIO(), err=io.StringIO())
        command = ("/bin/sh", "-c", script, "sh", *argv)
        assert one.harness("exec", *_where(real_cli), "--", *command) == EXIT_OK
        return json.loads(one.out.getvalue())

    wait = (
        'echo first-text >"$TMPDIR/note"; echo "$TMPDIR" >first; '
        "while [ ! -e done ]; do sleep 1; done; cat $TMPDIR/note; ls $TMPDIR/new"
    )
    try:
        with ThreadPoolExecutor(1) as pool:
            first = pool.submit(session, wait)
            try:
                deadline = time.monotonic() + 40
                while not (space / "first").exists() or not (space / "first").read_text():
                    assert time.monotonic() < deadline and not first.done()
                    time.sleep(0.2)
                place = (space / "first").read_text(encoding="utf-8").strip()
                assert Path(place, "note").read_text(encoding="utf-8") == "first-text\n"
                script = OTHER_SESSION.replace("SHARED", str(planted))
                assert session(script, place)["stdout"] == "own\n"
            finally:
                (space / "done").touch()
            assert first.result()["stdout"] == "first-text\n"
    finally:
        shutil.rmtree(planted)
        if made_shared:
            shutil.rmtree(shared)
    assert not os.path.lexists(os.path.dirname(place))


@pytest.mark.integration
def test_a_resumed_session_gets_a_new_temp_directory(real_cli: RealCli) -> None:
    assert real_cli.harness("init", *_where(real_cli)) == EXIT_OK, real_cli.err.getvalue()
    environ = dict(real_cli.environ)
    calls = [bash_call(f'echo "$TMPDIR" >{n}; echo x >"$TMPDIR/f"') for n in ("one", "two")]
    # The script counts the results it is shown. The second call comes only when the first one is in
    # the history, so a second file means that the session was resumed.
    for played, more in ((calls[:1], ()), (calls, ("--continue",))):
        with ScriptedModel(played) as model:
            real_cli.environ = model.environment(environ)
            where = (*_where(real_cli), "--unattended")
            assert real_cli.harness("run", *where, "--", "-p", "go on", *more) == EXIT_OK
    places = [Path(real_cli.workspace, name).read_text(encoding="utf-8") for name in ("one", "two")]
    assert places[0] != places[1]
    assert not [place for place in places if os.path.lexists(os.path.dirname(place.strip()))]
