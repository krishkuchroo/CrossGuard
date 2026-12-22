"""``make eval``. A stand-in for ``uv`` is first on the path, so that no real run can begin."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]

type Make = Callable[..., subprocess.CompletedProcess[str]]

pytestmark = pytest.mark.skipif(shutil.which("make") is None, reason="there is no make")


@pytest.fixture
def started(tmp_path: Path) -> Path:
    """The file to which the stand-in writes its arguments."""
    return tmp_path / "started"


@pytest.fixture
def make(tmp_path: Path, started: Path) -> Make:
    programs = tmp_path / "programs"
    programs.mkdir()
    uv = programs / "uv"
    uv.write_text(f"#!/bin/sh\necho \"$*\" >>'{started}'\n")
    uv.chmod(0o755)
    # Nothing from outside: make takes every variable of the environment as one of its own.
    environment = {"PATH": f"{programs}{os.pathsep}{os.environ['PATH']}", "LC_ALL": "C"}

    def make(*arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["make", *arguments],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )

    return make


@pytest.mark.parametrize(
    ("options", "command"),
    [
        (["SUITE=e1"], "run crossguard-eval run e1"),
        (
            ["SUITE=e2", "SYSTEM=silent-control"],
            "run crossguard-eval run e2 --system silent-control",
        ),
    ],
)
def test_make_eval_calls_the_command(
    options: list[str], command: str, make: Make, started: Path
) -> None:
    shown = make("-n", "eval", *options)
    assert shown.returncode == 0
    assert shown.stdout.splitlines()[-1].strip() == f"uv {command}"
    assert not started.exists()
    # Also although a directory of that name exists.
    assert make("eval", *options).returncode == 0
    assert started.read_text() == f"{command}\n"


@pytest.mark.parametrize("options", [[], ["SUITE="], ["SUITE= "], ["SYSTEM=silent-control"]])
def test_without_a_suite_nothing_starts(options: list[str], make: Make, started: Path) -> None:
    done = make("eval", *options)
    assert done.returncode != 0
    assert done.stderr.startswith("usage: make eval SUITE=")
    assert not started.exists()


def test_the_other_target_stays_as_it_was(make: Make) -> None:
    words = make("-n", "audit-verify").stdout.split()
    assert " ".join(words) == "uv run crossguard audit verify"
