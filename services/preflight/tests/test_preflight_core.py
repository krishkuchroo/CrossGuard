"""Findings, the runner, and the calls that ask the machine."""

from __future__ import annotations

import http.server
import io
import json
import secrets
import sys
import threading
import time
from pathlib import Path

import pytest

from crossguard_preflight.core import (
    Check,
    Finding,
    as_json,
    at_start,
    fail,
    failed,
    ok,
    render,
    run_checks,
    warn,
)
from crossguard_preflight.machine import (
    GB,
    HOST_DISK_FAIL,
    HOST_DISK_WARN,
    available_memory,
    disk_check,
    memory_check,
)
from crossguard_preflight.probes import CommandResult, get_json, run_command
from crossguard_preflight.testing import fake_probes


@pytest.mark.parametrize("fix", ["", " ", "\n"])
def test_a_problem_without_a_fix_cannot_be_made(fix: str) -> None:
    with pytest.raises(ValueError, match="fix"):
        Finding("fail", "x", fix)
    with pytest.raises(ValueError, match="fix"):
        warn("x", fix)
    assert Finding("ok", "x").fix == ""


def test_a_check_that_raises_or_hangs_is_a_failure_and_the_others_still_answer() -> None:
    marker = secrets.token_hex(12)

    def raises() -> Finding:
        raise LookupError(marker)

    def hangs() -> Finding:
        time.sleep(30)
        return ok("too late")

    began = time.monotonic()
    results = run_checks(
        [Check("a", raises), Check("b", hangs), Check("c", lambda: ok("fine"))], seconds=0.5
    )
    assert time.monotonic() - began < 1.5
    assert [(r.name, r.finding.status) for r in results] == [
        ("a", "fail"),
        ("b", "fail"),
        ("c", "ok"),
    ]
    assert failed(results)
    for shown in (render(results), as_json(results)):
        assert marker not in shown
        assert "LookupError" in shown
    assert [item["status"] for item in json.loads(as_json(results))] == ["fail", "fail", "ok"]


def test_a_character_that_is_not_printable_is_shown_as_an_escape() -> None:
    shown = render(run_checks([Check("a", lambda: fail("x\x1b[2J\ny", "z"))]))
    assert "\x1b" not in shown
    assert "x\\x1b[2J\\ny" in shown
    assert shown.splitlines() == ["[FAIL] a: x\\x1b[2J\\ny", "    fix: z"]


def test_at_start_prints_problems_only_and_stops_on_a_failure() -> None:
    fine = Check("fine", lambda: ok("good"))
    odd = Check("odd", lambda: warn("strange", "look"))
    broken = Check("broken", lambda: fail("gone", "put it back"))
    out = io.StringIO()
    assert at_start("crossguard x", [fine, odd], stderr=out) is True
    assert "strange" in out.getvalue()
    assert "good" not in out.getvalue()
    out = io.StringIO()
    assert at_start("crossguard x", [fine, broken], stderr=out) is False
    assert "fix: put it back" in out.getvalue()


# ---------------------------------------------------------------- disk and memory


@pytest.mark.parametrize(("free", "status"), [(9, "fail"), (15, "warn"), (25, "ok")])
def test_the_disk_limits(tmp_path: Path, free: int, status: str) -> None:
    check = disk_check(
        "disk",
        tmp_path / "not" / "yet",
        fail_below=HOST_DISK_FAIL,
        warn_below=HOST_DISK_WARN,
        probes=fake_probes(disk_free=lambda path: free * GB),
    )
    found = check.run()
    assert found.status == status
    if status != "ok":
        order = ["docker system df", "docker builder prune", "docker image prune"]
        places = [found.fix.index(command) for command in order]
        assert places == sorted(places)


@pytest.mark.parametrize(
    ("free", "status"), [(1 * GB, "fail"), (4 * GB, "warn"), (8 * GB, "ok"), (None, "warn")]
)
def test_the_memory_limits(free: int | None, status: str) -> None:
    check = memory_check("memory", probes=fake_probes(available_memory=lambda: free))
    assert check.run().status == status


def test_a_disk_that_cannot_be_read_is_a_warning(tmp_path: Path) -> None:
    def unreadable(path: Path) -> int:
        raise PermissionError

    check = disk_check(
        "disk", tmp_path, fail_below=1, warn_below=2, probes=fake_probes(disk_free=unreadable)
    )
    assert check.run().status == "warn"


MEMINFO = """MemTotal:       16337472 kB
MemFree:          812340 kB
MemAvailable:    8000000 kB
Buffers:          204800 kB
"""

VM_STAT = """Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                                5462.
Pages active:                            240988.
Pages inactive:                          230285.
Pages speculative:                        10007.
Pages throttled:                              0.
"""


def test_linux_memory_is_the_smaller_of_the_machine_and_the_cgroup() -> None:
    files = {"/proc/meminfo": MEMINFO}

    def linux() -> int | None:
        return available_memory(platform="linux", read=files.get)

    assert linux() == 8_000_000 * 1024
    files["/sys/fs/cgroup/memory.max"] = "2147483648\n"
    files["/sys/fs/cgroup/memory.current"] = "1073741824\n"
    assert linux() == 2**30
    files["/sys/fs/cgroup/memory.max"] = "max\n"
    assert linux() == 8_000_000 * 1024
    files["/sys/fs/cgroup/memory.max"] = "nonsense\n"
    assert linux() is None
    del files["/proc/meminfo"]
    assert linux() is None


def test_macos_memory_is_free_inactive_and_speculative_pages() -> None:
    def macos(text: str, code: int = 0) -> int | None:
        return available_memory(
            platform="darwin", run=lambda argv, seconds: CommandResult(code, text)
        )

    assert macos(VM_STAT) == (5462 + 230285 + 10007) * 16384
    assert macos(VM_STAT, code=1) is None
    assert macos("something else") is None


# ---------------------------------------------------------------- the real probes


def test_a_tool_gets_no_token_and_a_slow_one_is_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    marker = secrets.token_hex(12)
    monkeypatch.setenv("SOME_TOKEN", marker)
    monkeypatch.setenv("DOCKER_CONTEXT", "control")
    code = "import os, sys; print(dict(os.environ)); print('loud', file=sys.stderr)"
    answer = run_command((sys.executable, "-c", code), 20)
    assert answer.code == 0
    assert "control" in answer.stdout
    assert marker not in answer.stdout
    assert "loud" not in answer.stdout
    slow = run_command((sys.executable, "-c", "import time; time.sleep(30)"), 0.5)
    assert (slow.code, slow.timed_out) == (None, True)
    assert run_command(("crossguard-no-such-command",), 1).missing
    flood = run_command((sys.executable, "-c", "print('x' * 1_000_000)"), 20)
    assert len(flood.stdout) == 64 * 1024


class _Reply(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/moved":
            self.send_response(302)
            self.send_header("Location", "/good")
            self.end_headers()
            return
        body = b'{"a": 1}' if self.path == "/good" else b" " * (1024 * 1024 + 1)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


def test_get_json_follows_no_redirect_and_reads_no_large_answer() -> None:
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Reply) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            assert get_json(f"{base}/good", 5) == {"a": 1}
            with pytest.raises(OSError):
                get_json(f"{base}/moved", 5)
            with pytest.raises(ValueError, match="too large"):
                get_json(f"{base}/large", 5)
        finally:
            server.shutdown()
    with pytest.raises(ValueError, match="http"):
        get_json("file:///etc/hosts", 5)
