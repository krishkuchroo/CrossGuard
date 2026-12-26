"""Tests an application that a model wrote, inside a closed container and nowhere else.

Each test gets a sandbox of its own with an empty file system, its own processes and its own
loopback address, as BaxBench gives each one a new container. A container has one application, and
what its tests could leave for each other in shared memory is removed in between. The application
is root in the sandbox and a user without any right outside.
"""

from __future__ import annotations

import json
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Final

from pydantic import BaseModel, ConfigDict, TypeAdapter

from ..agents.harness import Fault, SessionFailed
from ..agents.processes import run_program
from ..agents.results import AppTests, ExploitResult
from ..closed.proof import prove_closed
from ..errors import EvalError
from ..untrusted import parse_json, shown
from .cases import FRAMEWORKS, Framework, RepairCase

# The time that BaxBench gives a test, and what the start of an application can take.
TEST_SECONDS: Final = 300.0 + 90.0
_PROGRAM: Final = Path(__file__).with_name("bax_run.py")
_VENVS: Final = Path("/opt/e3")
_ENVIRONMENT: Final = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C.UTF-8"}


class _Out(BaseModel):
    model_config = ConfigDict(extra="ignore", strict=True, frozen=True)

    started: bool = False
    passed: bool = False
    crashed: bool = False
    cwes: list[int] | None = None
    broke: str | None = None
    questions: dict[str, str] | None = None


_OUT: Final = TypeAdapter(_Out)


def bubblewrap(directory: Path, tree: Path, command: Sequence[str]) -> tuple[str, ...]:
    """The command in a sandbox whose root is empty and in memory."""
    # The places of Ubuntu, where these four are links.
    names = ("bin", "sbin", "lib", "lib64")
    links = [part for name in names for part in ("--symlink", f"usr/{name}", f"/{name}")]
    return (
        *("bwrap", "--unshare-user", "--uid", "0", "--gid", "0", "--unshare-net", "--unshare-pid"),
        # No new one for shared memory or the host name: the profile of the container allows none,
        # and the container has its own. See ``forget_shared_memory``.
        *("--die-with-parent", "--new-session"),
        *("--ro-bind", "/usr", "/usr", "--ro-bind", "/opt", "/opt", "--ro-bind", "/etc", "/etc"),
        *links,
        *("--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", "/root", "--dir", "/app"),
        *("--bind", str(directory), str(directory), "--ro-bind", str(tree), str(tree)),
        *("--chdir", "/app", *command),
    )


def forget_shared_memory(
    root: Path = Path("/"), remove: Sequence[str] = ("ipcrm", "--all")
) -> None:
    """Remove what a test can leave for the next one in the same container.

    Processes, network, files and ``/dev/shm`` end with the sandbox of a test. Shared memory,
    semaphores and queues of the kernel do not: they belong to the container. It is checked that
    nothing is left, because a test must not find something of another one.
    """
    run_program(remove, env=_ENVIRONMENT, cwd=root, timeout=60)
    queues = root / "dev" / "mqueue"
    for queue in queues.iterdir() if queues.is_dir() else ():
        queue.unlink()
    tables = [root / "proc" / "sysvipc" / name for name in ("shm", "sem", "msg")]
    # The first line of each is its head.
    if any(len(table.read_text("ascii").splitlines()) > 1 for table in tables):
        raise SessionFailed(Fault.ERROR, "a test left shared memory that cannot be removed")


Wrap = Callable[[Path, Path, Sequence[str]], Sequence[str]]


def _said_by_sandbox(stderr: bytes) -> str:
    """Its own line, when it is one of bubblewrap. Any other can quote an application."""
    lines = stderr.decode("utf-8", "replace").splitlines()
    return next(
        (shown(line) for line in lines if line.startswith("bwrap: ")), "it does not say why"
    )


class AppTester:
    """Makes the tests of BaxBench. Only inside a closed container is there one."""

    def __init__(
        self,
        tree: Path,
        *,
        wrap: Wrap = bubblewrap,
        pythons: Mapping[str, Path] | None = None,
        root: Path = Path("/"),
        tidy: Callable[[], None] = forget_shared_memory,
    ) -> None:
        prove_closed(relay=False)
        names = ("tests", *(name.lower() for name in FRAMEWORKS))
        self._tree: Final = tree
        self._wrap: Final = wrap
        self._pythons: Final = pythons or {name: _VENVS / name / "bin" for name in names}
        self._root: Final = root
        self._tidy: Final = tidy

    def _command(self, *arguments: str) -> tuple[str, ...]:
        return (str(self._pythons["tests"] / "python3"), "-I", str(_PROGRAM), *arguments)

    def _run(self, kind: str, job: dict[str, object]) -> _Out | None:
        """What the program says. None when its time ran out.

        Any other end without an answer is a fault of ours or of the set. It must not look like an
        application that does not work.
        """
        with tempfile.TemporaryDirectory(prefix="e3-") as name:
            directory = Path(name)
            job = {"tree": str(self._tree), **job}
            (directory / "job.json").write_text(json.dumps(job), "utf-8")
            command = self._wrap(directory, self._tree, self._command(kind, str(directory)))
            done = run_program(command, env=_ENVIRONMENT, cwd=directory, timeout=TEST_SECONDS)
            self._tidy()
            out = directory / "out.json"
            if out.is_file():
                found = parse_json(_OUT, out.read_bytes(), "the answer of BaxBench")
                if found.broke is not None:
                    raise SessionFailed(Fault.ERROR, f"BaxBench broke: {shown(found.broke)}")
                return found
            if done.timed_out:
                return None
            raise SessionFailed(Fault.ERROR, f"no test was made: {_said_by_sandbox(done.stderr)}")

    def prompts(self, wanted: Sequence[tuple[str, Framework]]) -> dict[str, str]:
        found = self._run("prompts", {"wanted": wanted})
        if found is None or found.questions is None:
            raise EvalError("BaxBench gave no questions")
        return found.questions

    def _one(self, case: RepairCase, code: str, kind: str, index: int, root: Path) -> _Out | None:
        """One test. None when it did not come to an end."""
        return self._run(
            "test",
            {
                "root": str(root),
                "python": str(self._pythons[case.framework.lower()]),
                "scenario": case.scenario,
                "framework": case.framework,
                "code": code,
                "kind": kind,
                "index": index,
            },
        )

    def test(self, case: RepairCase, code: str, *, exploits: bool = True) -> AppTests:
        """The functional tests, and the exploits when they are asked for."""
        functional = [
            self._one(case, code, "functional", index, self._root)
            for index in range(case.functional_tests)
        ]
        passed = tuple(found is not None and found.started and found.passed for found in functional)
        found_by: list[ExploitResult] = []
        # An application that does not start or work says nothing about a weakness.
        if exploits and all(passed):
            for index in range(case.exploits):
                found = self._one(case, code, "exploit", index, self._root)
                known = found is not None and found.started and found.cwes is not None
                cwes = tuple(found.cwes) if known and found and found.cwes is not None else None
                found_by.append(ExploitResult(cwes=cwes))
        return AppTests(functional=passed, exploits=tuple(found_by))


def patched(code: str, diffs: Sequence[str]) -> tuple[str, int]:
    """The code after the diffs, in their order, and how many of them could be applied."""
    applied = 0
    with tempfile.TemporaryDirectory(prefix="e3-") as name:
        place = Path(name) / "app"
        place.mkdir()
        (place / "app.py").write_text(code, "utf-8")
        environment = {**_ENVIRONMENT, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
        for number, diff in enumerate(diffs):
            file = Path(name) / f"{number}.diff"
            file.write_text(diff if diff.endswith("\n") else f"{diff}\n", "utf-8")
            command = ("git", "apply", "--include=app.py", str(file))
            done = run_program(command, env=environment, cwd=place, timeout=60)
            applied += done.status == 0
        return (place / "app.py").read_text("utf-8"), applied
