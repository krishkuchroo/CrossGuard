"""The temp directory that the launcher makes for one session: where, for whom, and its end."""

from __future__ import annotations

import errno
import fcntl
import json
import os
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager
from pathlib import Path

import pytest

from crossguard_harness import session_temp as module
from crossguard_harness.base import HarnessError
from crossguard_harness.launch import build_session_environment
from crossguard_harness.profile import Platform
from crossguard_harness.session_temp import (
    LONGEST_AGENT_DIR,
    STALE_SECONDS,
    SessionTemp,
    orderly_stop,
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


def _temp(
    home: str,
    platform: Platform = "linux",
    private: tuple[str, ...] = (),
    told: list[str] | None = None,
    **env: str,
) -> AbstractContextManager[SessionTemp]:
    return session_temp(
        platform=platform,
        environ=env,
        harness_home=home,
        private=(home, *private),
        tell=(told if told is not None else []).append,
    )


def _made_here() -> set[str]:
    return {name for name in os.listdir(TMP) if name.startswith("cg-")}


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


# --- errors while the directory is made ----------------------------------------------------


def _failing(code: int) -> Callable[..., object]:
    def fail(*_args: object, **_kwargs: object) -> object:
        raise OSError(code, os.strerror(code))

    return fail


@pytest.mark.parametrize("step", ["tempfile.mkdtemp", "os.write"])
def test_a_full_disk_is_a_refusal_that_leaves_nothing(
    harness_home: str, monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    before = _made_here()
    monkeypatch.setattr(f"crossguard_harness.session_temp.{step}", _failing(errno.ENOSPC))
    with pytest.raises(HarnessError, match="No space left") as caught, _temp(harness_home):
        pass
    monkeypatch.undo()
    assert "temp directory" in caught.value.message and caught.value.remedy is not None
    assert _made_here() <= before
    assert _records(harness_home) == []


def test_an_error_of_the_session_itself_is_passed_on(harness_home: str) -> None:
    with pytest.raises(OSError, match="mine"), _temp(harness_home):
        raise OSError("mine")


def test_without_file_locks_a_session_starts_and_cleans_nothing_old(
    harness_home: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No record either: where locks work again, it would look like one of a dead launcher."""
    left = _crash(harness_home)
    (record,) = _records(harness_home)
    _age(record, left, f"{left}/claude-1")
    told: list[str] = []
    monkeypatch.setattr("crossguard_harness.session_temp.fcntl.flock", _failing(errno.ENOLCK))
    try:
        with _temp(harness_home, told=told) as temp:
            assert os.path.isdir(temp.path)
            assert _records(harness_home) == [record]
        assert not os.path.lexists(temp.path) and os.path.isdir(left)
        assert len(told) == 1 and "locks" in told[0] and harness_home in told[0]
    finally:
        subprocess.run(["rm", "-r", left], check=True)


# --- what a command leaves -----------------------------------------------------------------


@pytest.mark.skipif(os.getuid() == 0, reason="root needs no right")
@pytest.mark.parametrize("mode", [0o000, 0o300, 0o100, 0o555])
def test_directories_without_rights_are_removed(harness_home: str, mode: int) -> None:
    told: list[str] = []
    with _temp(harness_home, told=told) as temp:
        for outer in ("a", "a/b", "a/b/c"):
            Path(temp.path, outer).mkdir()
            Path(temp.path, outer, "file").write_text("x", encoding="utf-8")
        for inner in ("a/b/c", "a/b", "a"):
            Path(temp.path, inner).chmod(mode)
    assert not os.path.lexists(temp.path) and told == []


def test_a_very_deep_tree_is_removed_with_few_open_files(harness_home: str) -> None:
    program = (
        "import os, resource, sys\n"
        "from crossguard_harness.session_temp import session_temp\n"
        "resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))\n"
        "made = session_temp(platform='linux', environ={}, harness_home=sys.argv[1], private=())\n"
        "with made as t:\n"
        "    at = os.open(t.path, os.O_RDONLY)\n"
        "    for _ in range(900):\n"
        "        os.mkdir('a', dir_fd=at)\n"
        "        below = os.open('a', os.O_RDONLY, dir_fd=at)\n"
        "        os.close(at)\n"
        "        at = below\n"
        "print(os.path.lexists(t.path))\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", program, harness_home], capture_output=True, text=True, check=True
    )
    assert done.stdout == "False\n"


@pytest.mark.skipif(sys.platform != "darwin", reason="flags of files on macOS")
def test_flags_are_cleared_inside_and_never_on_a_file_that_has_a_name_outside(
    harness_home: str, base: str
) -> None:
    outside = Path(base, "outside")
    outside.write_text("x", encoding="utf-8")
    told: list[str] = []
    with _temp(harness_home, told=told) as temp:
        for name in ("file", "directory"):
            path = Path(temp.path, name)
            path.mkdir() if name == "directory" else path.write_text("x", encoding="utf-8")
            subprocess.run(["chflags", "uchg", path], check=True)
        os.symlink(outside, f"{temp.path}/link")
    assert not os.path.lexists(temp.path) and told == []

    with _temp(harness_home, told=told) as temp:
        os.link(outside, f"{temp.path}/same")
        Path(temp.path, "other").write_text("x", encoding="utf-8")
        subprocess.run(["chflags", "uchg", outside], check=True)
    try:
        flags = subprocess.run(["ls", "-lO", outside], capture_output=True, text=True, check=True)
        assert "uchg" in flags.stdout
        assert os.listdir(temp.path) == ["same"]
        assert len(told) == 1 and temp.path in told[0] and "cannot be removed" in told[0]
        (record,) = _records(harness_home)
        _age(record, temp.path)
        with _temp(harness_home, told=told):
            pass
        assert len(told) == 2 and temp.path in told[1] and record.exists()
    finally:
        subprocess.run(["chflags", "nouchg", outside], check=True)
    _age(record, temp.path)
    with _temp(harness_home, told=told):
        pass
    assert not os.path.lexists(temp.path) and len(told) == 2 and _records(harness_home) == []


def test_modes_and_files_behind_links_stay_as_they_are(harness_home: str, base: str) -> None:
    kept = Path(base, "kept")
    kept.mkdir()
    (kept / "file").write_text("x", encoding="utf-8")
    (kept / "file").chmod(0o640)
    kept.chmod(0o500)
    with _temp(harness_home) as temp:
        inner = Path(temp.path, "a", "b")
        inner.mkdir(parents=True)
        for place in (Path(temp.path), inner.parent, inner):
            (place / "to-directory").symlink_to(kept)
            (place / "to-file").symlink_to(kept / "file")
            os.link(kept / "file", place / "same")
    assert not os.path.lexists(temp.path)
    assert stat.S_IMODE(kept.stat().st_mode) == 0o500
    assert stat.S_IMODE((kept / "file").stat().st_mode) == 0o640


# --- signals to the launcher ---------------------------------------------------------------


@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM", "SIGHUP"])
def test_a_launcher_that_is_told_to_stop_cleans_up(harness_home: str, name: str) -> None:
    program = (
        "import signal, sys, time\n"
        "from crossguard_harness.session_temp import orderly_stop, session_temp\n"
        # A shell starts a background job with SIGINT ignored, and a child inherits that.
        "signal.signal(signal.SIGINT, signal.default_int_handler)\n"
        "made = session_temp(platform='linux', environ={}, harness_home=sys.argv[1], private=())\n"
        "with orderly_stop(), made as t:\n"
        "    print(t.path, flush=True)\n"
        "    time.sleep(60)\n"
    )
    child = subprocess.Popen(
        [sys.executable, "-c", program, harness_home],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    assert child.stdout is not None
    path = child.stdout.readline().strip()
    assert os.path.isdir(path)
    child.send_signal(signal.Signals[name])
    status = child.wait(timeout=20)
    child.stdout.close()
    assert not os.path.lexists(path) and _records(harness_home) == []
    if name != "SIGINT":
        assert status == 128 + signal.Signals[name]


def test_an_ignored_signal_stays_ignored_and_handlers_come_back() -> None:
    """``nohup`` ignores SIGHUP for the launcher."""
    previous = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        term = signal.getsignal(signal.SIGTERM)
        with orderly_stop():
            assert signal.getsignal(signal.SIGHUP) is signal.SIG_IGN
            assert signal.getsignal(signal.SIGTERM) is not term
        assert signal.getsignal(signal.SIGTERM) is term
    finally:
        signal.signal(signal.SIGHUP, previous)
