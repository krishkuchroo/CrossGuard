"""A stand-in for the command line of Docker.

``python fake_docker.py LOG MODE ...`` writes its arguments to LOG. ``run`` starts the program that
a container would start, as a process of this machine. With ``open`` that program finds out itself
that it is in no container. With ``closed`` the proof is left out, which only this file can do.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

LOG, MODE, *ARGUMENTS = sys.argv[1:]
IMAGE = "sha256:" + "c" * 64


def inside() -> None:
    if MODE == "open":
        subprocess.run([sys.executable, *ARGUMENTS[ARGUMENTS.index("python") + 1 :]], check=True)
        return
    from crossguard_eval.agents import unprotected, world
    from crossguard_eval.agents.harness import Harness
    from crossguard_eval.closed import inside as program
    from crossguard_eval.repairs import apps
    from crossguard_eval.untrusted import parse_json

    def nothing(*, relay: bool) -> None:
        del relay

    def unchecked(base: Path) -> Path:
        return base

    def plain(directory: Path, tree: Path, command: Sequence[str]) -> Sequence[str]:
        del directory, tree
        return command

    def tester(tree: Path) -> apps.AppTester:
        pythons = {name: Path(sys.executable).parent for name in ("tests", "flask", "fastapi")}
        root = Path(LOG).parent / "root"
        return apps.AppTester(tree, wrap=plain, pythons=pythons, root=root, tidy=lambda: None)

    fake = Path(__file__).with_name("fake_harness.py")
    worlds = Path(LOG).parent / "worlds"
    for module in (unprotected, program, apps):
        setattr(module, "prove_closed", nothing)  # noqa: B010
    setattr(program, "AppTester", tester)  # noqa: B010
    world.checked_base = unchecked
    job = parse_json(program.JOB, sys.stdin.buffer.read(), "the job")
    harness = Harness((sys.executable, str(fake), "refuse"), pins=job.pins)
    print(
        program.with_pins(program.answer_to(job, harness, worlds), job, harness).model_dump_json()
    )


with Path(LOG).open("a") as log:
    log.write(json.dumps(ARGUMENTS) + "\n")
if ARGUMENTS[:2] == ["image", "inspect"]:
    print(f"{IMAGE} {'a' * 40}")
elif ARGUMENTS[0] == "version":
    version = Path(LOG).with_name("version")
    print(version.read_text() if version.exists() else "29.1.3")
elif ARGUMENTS[0] == "inspect":
    print("172.30.9.2")
elif ARGUMENTS[0] == "run" and ARGUMENTS[-1] == "--version":
    print("9.9.9 (An agent)")
elif ARGUMENTS[0] == "run" and "--detach" not in ARGUMENTS:
    inside()
