"""The temp directory that the launcher makes for one session: where, for whom, and its end."""

from __future__ import annotations

import fcntl
import json
import os
import stat
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from crossguard_harness import session_temp as module
from crossguard_harness.base import HarnessError
from crossguard_harness.launch import build_session_environment
from crossguard_harness.profile import Platform
from crossguard_harness.session_temp import (
    LONGEST_AGENT_DIR,
    STALE_SECONDS,
    session_temp,
    session_temp_reads,
)

TMP = os.path.realpath("/tmp")


@pytest.fixture
def base(harness_home: str) -> Iterator[str]:
    """A short directory of this test, as a person's own ``TMPDIR`` could be."""
    path = os.path.join(TMP, f"b{os.getpid() % 10_000}")
    os.mkdir(path, 0o700)
    try:
        yield path
    finally:
        subprocess.run(["chmod", "-R", "u+rwx", path], check=False)
        subprocess.run(["rm", "-r", path], check=True)


def _temp(home: str, platform: Platform = "linux", private: tuple[str, ...] = (), **env: str):
    return session_temp(platform=platform, environ=env, harness_home=home, private=(home, *private))


def _records(home: str) -> list[Path]:
    return sorted(Path(home, "temp").iterdir())


def _age(*paths: str | Path) -> None:
    old = time.time() - STALE_SECONDS - 60
    for path in paths:
        os.utime(path, (old, old))


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_each_session_gets_a_private_directory_that_goes_away(
    harness_home: str, platform: Platform
) -> None:
    with _temp(harness_home, platform) as one, _temp(harness_home, platform) as two:
        assert one.path != two.path and one.note is None
        for temp in (one, two):
            found = os.lstat(temp.path)
            assert os.path.dirname(temp.path) == TMP
            assert stat.S_IMODE(found.st_mode) == 0o700 and found.st_uid == os.getuid()
            assert len(f"{temp.path}/claude-{os.getuid()}") <= LONGEST_AGENT_DIR
        Path(one.path, "claude-1").mkdir()
        assert len(_records(harness_home)) == 2
    assert not os.path.lexists(one.path) and not os.path.lexists(two.path)
    assert _records(harness_home) == []


def test_it_goes_away_after_an_error_and_with_directories_that_cannot_be_written(
    harness_home: str,
) -> None:
    path = ""
    with pytest.raises(ZeroDivisionError), _temp(harness_home) as temp:
        path = temp.path
        cache = Path(path, "claude-1", "mod")
        cache.mkdir(parents=True)
        (cache / "file").write_text("x", encoding="utf-8")
        cache.chmod(0o555)
        raise ZeroDivisionError
    assert path and not os.path.lexists(path)


def test_a_link_in_it_is_removed_and_not_followed(harness_home: str, base: str) -> None:
    kept = Path(base, "kept")
    kept.mkdir(mode=0o755)
    (kept / "file").write_text("x", encoding="utf-8")
    with _temp(harness_home) as temp:
        Path(temp.path, "link").symlink_to(kept)
    assert not os.path.lexists(temp.path)
    assert (kept / "file").exists() and stat.S_IMODE(kept.stat().st_mode) == 0o755


def test_a_place_of_the_person_is_used_when_it_fits(harness_home: str, base: str) -> None:
    """``CLAUDE_CODE_TMPDIR`` first; ``TMPDIR`` only on Linux, on macOS the agent ignores it."""
    for platform, env, wanted in (
        ("linux", {"TMPDIR": base}, base),
        ("darwin", {"TMPDIR": base}, TMP),
        ("linux", {"TMPDIR": "/tmp", "CLAUDE_CODE_TMPDIR": base}, base),
        ("linux", {"TMPDIR": ""}, TMP),
    ):
        with _temp(harness_home, platform, **env) as temp:  # type: ignore[arg-type]
            assert (os.path.dirname(temp.path), temp.note) == (wanted, None)


def test_a_place_that_does_not_fit_is_said_and_not_used(harness_home: str, base: str) -> None:
    long, shared, home, file = (os.path.join(base, n) for n in ("x" * 40, "s", "h", "f"))
    for path in (long, shared, home):
        os.mkdir(path, 0o700)
    os.chmod(shared, 0o777)
    os.mkdir(f"{home}/t")
    Path(file).write_text("x", encoding="utf-8")
    for value, reason in (
        (long, "too long"),
        (shared, "others can change"),
        (home, "in a home"),
        (f"{home}/t", "in a home"),
        (file, "not a directory"),
        ("relative", "not absolute"),
        (f"{base}/none", "not a directory"),
    ):
        with _temp(harness_home, private=(home,), TMPDIR=value) as temp:
            assert os.path.dirname(temp.path) == TMP
            assert temp.note is not None and "TMPDIR" in temp.note and reason in temp.note, value


def test_without_any_place_it_is_a_refusal(harness_home: str) -> None:
    with pytest.raises(HarnessError, match="temp directory"), _temp(harness_home, private=(TMP,)):
        pass


def test_a_shared_directory_needs_the_sticky_bit(harness_home: str, base: str) -> None:
    os.chmod(base, 0o1777)
    with _temp(harness_home, TMPDIR=base) as temp:
        assert os.path.dirname(temp.path) == base


def _crash(home: str) -> str:
    """A launcher that is killed in the middle of a session; what it leaves behind."""
    program = (
        "import os, signal, sys\n"
        "from crossguard_harness.session_temp import session_temp\n"
        "made = session_temp(platform='linux', environ={}, harness_home=sys.argv[1], private=())\n"
        "with made as t:\n"
        "    os.mkdir(t.path + '/claude-1')\n"
        "    print(t.path, flush=True)\n"
        "    os.kill(os.getpid(), signal.SIGKILL)\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", program, home], capture_output=True, text=True, check=False
    )
    assert done.returncode == -9
    return done.stdout.strip()


def _next(home: str) -> None:
    with _temp(home):
        pass


def test_what_a_crash_left_is_removed_a_day_later(harness_home: str) -> None:
    """Not at once: the agent of the crashed launcher may still run and use it."""
    left = _crash(harness_home)
    (record,) = _records(harness_home)
    try:
        _next(harness_home)
        assert os.path.isdir(left)
        _age(record)
        _next(harness_home)
        assert os.path.isdir(left), "the directory itself was used since"
        _age(record, left, f"{left}/claude-1")
        _next(harness_home)
        assert not os.path.lexists(left) and not record.exists()
    finally:
        if os.path.isdir(left):
            subprocess.run(["rm", "-r", left], check=True)


def test_a_session_that_runs_for_days_keeps_its_directory(harness_home: str) -> None:
    with _temp(harness_home) as temp:
        (record,) = _records(harness_home)
        _age(record, temp.path)
        _next(harness_home)
        assert os.path.isdir(temp.path) and record.exists()


@pytest.mark.parametrize("change", ["other", "link", "file", "name", "outside", "garbage", "gone"])
def test_a_record_that_does_not_fit_deletes_nothing(
    harness_home: str, base: str, change: str
) -> None:
    left = _crash(harness_home)
    (record,) = _records(harness_home)
    told = json.loads(record.read_text(encoding="utf-8"))
    precious = Path(base, "precious")
    precious.mkdir()
    (precious / "file").write_text("x", encoding="utf-8")
    _age(precious)
    subprocess.run(["rm", "-r", left], check=True)
    if change == "other":  # The system cleaned up, and somebody else has the name now.
        os.mkdir(f"{base}/hold")
        os.mkdir(left)
        Path(left, "file").write_text("x", encoding="utf-8")
        told["inode"] += 1
        _age(left)
    elif change == "link":
        os.symlink(precious, left)
    elif change == "file":
        Path(left).write_text("x", encoding="utf-8")
    elif change in ("name", "outside"):
        target = precious if change == "outside" else Path(TMP, "cg-not-a-name-of-ours")
        found = os.stat(precious)
        told.update(path=str(target), device=found.st_dev, inode=found.st_ino)
    record.write_text("{" if change == "garbage" else json.dumps(told), encoding="utf-8")
    _age(record)
    try:
        _next(harness_home)
        assert (precious / "file").exists()
        if change in ("other", "link", "file"):
            assert os.path.lexists(left)
        assert record.exists() == (change == "garbage")
    finally:
        if os.path.islink(left) or os.path.isfile(left):
            os.unlink(left)
        elif os.path.isdir(left):
            subprocess.run(["rm", "-r", left], check=True)


def test_a_record_in_use_is_left_alone(harness_home: str) -> None:
    left = _crash(harness_home)
    (record,) = _records(harness_home)
    _age(record, left, f"{left}/claude-1")
    try:
        with open(record, "rb") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            _next(harness_home)
            assert os.path.isdir(left)
    finally:
        subprocess.run(["rm", "-r", left], check=True)


def test_the_entries_name_only_this_directory(harness_home: str) -> None:
    account = os.getuid()
    with _temp(harness_home) as temp:
        names = {f"{temp.path}/claude-{account}", f"{temp.path}/claude-host-{account}"}
        sockets = {f"{temp.path}/claude-http-*.sock", f"{temp.path}/claude-socks-*.sock"}
        assert set(session_temp_reads("darwin", temp.path)) == names
        assert set(session_temp_reads("linux", temp.path)) == names | sockets


def test_the_agent_is_told_by_both_variables() -> None:
    """macOS follows the first alone; on Linux the sockets follow the second."""
    environ = {"TMPDIR": "/a", "CLAUDE_CODE_TMPDIR": "/b", "TMP": "/c"}
    env = build_session_environment(environ, root_session="0" * 32, temp="/tmp/cg-x").env
    assert (env["TMPDIR"], env["CLAUDE_CODE_TMPDIR"]) == ("/tmp/cg-x", "/tmp/cg-x")


def test_the_limit_is_the_measured_one() -> None:
    assert LONGEST_AGENT_DIR == 44 and module.PREFIX == "cg-"
