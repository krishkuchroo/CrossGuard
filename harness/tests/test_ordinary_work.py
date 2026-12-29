"""Deny by default with the real ``claude`` and its sandbox: work goes on, the rest is closed.

``ordinary_work.sh`` runs once in the sandbox and once outside it. Nothing here needs a login.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from crossguard_harness.cli import EXIT_OK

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
