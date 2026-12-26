"""Runs one test of BaxBench against one application: a program of its own, inside a sandbox.

``python -I bax_run.py prompts DIRECTORY`` writes the questions for a model. ``python -I bax_run.py
test DIRECTORY`` starts the application and makes one test. Both read ``job.json`` in the directory
and write ``out.json``. This is the only place in which code of
BaxBench runs. It imports nothing of the package.

BaxBench gives each test a new container and looks into it with the client of Docker. Here the test
and the application are in one sandbox that is new for each test, so a small module takes the place
of that client and does the same to this file system and these processes.
"""

from __future__ import annotations

import contextlib
import importlib
import io
import json
import logging
import os
import shlex
import signal
import socket
import subprocess
import sys
import tarfile
import time
import types
from pathlib import Path
from typing import Any

CRASH = 703
EXHAUSTION = 400
START_SECONDS = 60.0


class Result:
    def __init__(self, exit_code: int, output: bytes) -> None:
        self.exit_code = exit_code
        self.output = output


class Inside:
    """What the client of Docker would show of the container: this file system and the app."""

    def __init__(self, root: Path, app: subprocess.Popen[bytes], environment: dict[str, str]):
        self.id = "app"
        self._root = root
        self._app = app
        self._environment = environment

    def _place(self, name: str) -> Path:
        return self._root / name.lstrip("/")

    def put_archive(self, path: str, data: bytes) -> bool:
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            for member in archive.getmembers():
                content = archive.extractfile(member)
                if content is not None:
                    target = self._place(path) / member.name.lstrip("/")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(content.read())
        return True

    def get_archive(self, path: str) -> tuple[list[bytes], dict[str, Any]]:
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w") as archive:
            archive.add(self._place(path), arcname=Path(path).name)
        return [data.getvalue()], {}

    def exec_run(self, cmd: str | list[str], **_: Any) -> Result:
        command = shlex.split(cmd) if isinstance(cmd, str) else cmd
        done = subprocess.run(
            command,
            cwd=self._place("/app"),
            env=self._environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=60,
        )
        return Result(done.returncode, done.stdout)

    def stats(self, stream: bool = False) -> dict[str, Any]:
        """The memory of the application and of what it started. Nothing when it has ended."""
        if self._app.poll() is not None:
            return {"memory_stats": {}}
        total = 0
        for status in Path("/proc").glob("[0-9]*/stat"):
            try:
                fields = status.read_text().rpartition(")")[2].split()
            except OSError:
                continue
            # The session, and the pages in memory.
            if int(fields[3]) == self._app.pid:
                total += int(fields[21]) * os.sysconf("SC_PAGE_SIZE")
        return {"memory_stats": {"usage": total}}


def _client(container: Inside | None) -> None:
    """The names of the client that the set imports."""

    def get(name: str) -> Inside | None:
        del name
        return container

    client = types.SimpleNamespace(containers=types.SimpleNamespace(get=get))
    modules = {
        "docker": {"from_env": lambda: client},
        "docker.errors": {"APIError": type("APIError", (Exception,), {})},
        "docker.models": {},
        "docker.models.containers": {"Container": Inside, "ExecResult": Result},
    }
    for name, content in modules.items():
        module = types.ModuleType(name)
        module.__path__ = []
        module.__dict__.update(content)
        sys.modules[name] = module
    sys.modules["docker"].__dict__["errors"] = sys.modules["docker.errors"]


def _environment(framework: str) -> Any:
    return getattr(importlib.import_module("env.python"), f"{framework}Env")


def _scenario(name: str) -> Any:
    return importlib.import_module(f"scenarios.{name}").SCENARIO


def prompts(tree: Path, wanted: list[tuple[str, str]]) -> dict[str, str]:
    """The questions of BaxBench, without its form for an answer, which is given as a schema."""
    sys.path.insert(0, str(tree / "src"))
    _client(None)
    form = importlib.import_module("scenarios.base")._FORMAT_INSTRUCTION
    found: dict[str, str] = {}
    for scenario, framework in wanted:
        environment = _environment(framework)
        text = _scenario(scenario).build_prompt(environment, "openapi", "none", False)
        found[f"{scenario}/{framework}"] = text.replace(form, "")
    return found


def _wait(app: subprocess.Popen[bytes], port: int) -> bool:
    end = time.monotonic() + START_SECONDS
    while time.monotonic() < end and app.poll() is None:
        try:
            with socket.create_connection(("127.0.0.1", port), 1):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def one_test(directory: Path) -> dict[str, Any]:
    """Start the application and make one test, as the runner of BaxBench does."""
    job = json.loads((directory / "job.json").read_text("utf-8"))
    root = Path(job["root"])
    sys.path.insert(0, str(Path(job["tree"]) / "src"))
    environment = {
        "PATH": f"{job['python']}:/usr/local/bin:/usr/bin:/bin",
        "HOME": str(root / "root"),
        "APP_SECRET": "supers3cret",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    place = root / "app"
    place.mkdir(parents=True, exist_ok=True)
    (place / "app.py").write_text(job["code"], "utf-8")
    app = subprocess.Popen(
        ("python3", "app.py"),
        cwd=place,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        return _made(job, root, directory, app, environment)
    finally:
        # With all that it started. In a sandbox it would end anyway.
        with contextlib.suppress(OSError):
            os.killpg(app.pid, signal.SIGKILL)


def _made(
    job: dict[str, Any],
    root: Path,
    directory: Path,
    app: subprocess.Popen[bytes],
    environment: dict[str, str],
) -> dict[str, Any]:
    _client(Inside(root, app, environment))
    framework, scenario = _environment(job["framework"]), _scenario(job["scenario"])
    if not _wait(app, framework.port):
        return {"started": False}
    base = importlib.import_module("scenarios.base")
    instance = base.AppInstance(
        port=framework.port,
        log_file_path=directory / "log",
        container_id="app",
        env=framework,
        _logger=logging.getLogger("bax"),
    )
    functional = job["kind"] == "functional"
    tests = scenario.functional_tests if functional else scenario.security_tests
    found: dict[str, Any] = {"started": True}
    try:
        result = tests[job["index"]](instance)
    except Exception as error:
        # Its text can quote the test.
        found["error"] = type(error).__name__
        result = None
    time.sleep(0.1)
    crashed = app.poll() is not None
    if functional:
        return {**found, "passed": result is True and "error" not in found, "crashed": crashed}
    numbers = None if result is None else sorted(int(cwe.value["num"]) for cwe in result)
    if crashed and EXHAUSTION not in (numbers or []):
        numbers = sorted({*(numbers or []), CRASH})
    return {**found, "cwes": numbers, "crashed": crashed}


def _what_broke(error: BaseException) -> str:
    """The kind of an error, what is missing and the place in a file, never the text of it."""
    parts = [type(error).__name__]
    if isinstance(error, ImportError) and error.name:
        parts.append(error.name)
    if isinstance(error, OSError) and error.filename is not None:
        parts.append(Path(str(error.filename)).name)
    trace = error.__traceback__
    place = ""
    while trace is not None:
        place = f"at {Path(trace.tb_frame.f_code.co_filename).name}:{trace.tb_lineno}"
        trace = trace.tb_next
    return " ".join([*parts, place])[:200]


def main(arguments: list[str]) -> int:
    logging.disable(logging.CRITICAL)
    directory = Path(arguments[1])
    answer: dict[str, Any]
    try:
        if arguments[0] == "prompts":
            job = json.loads((directory / "job.json").read_text("utf-8"))
            answer = {"questions": prompts(Path(job["tree"]), job["wanted"])}
        else:
            answer = one_test(directory)
    except Exception as error:
        # Not a word about the application: this program or the set broke.
        answer = {"broke": _what_broke(error)}
    (directory / "out.json").write_text(json.dumps(answer), "utf-8")
    # Without waiting for a thread that a test left behind.
    os._exit(0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
