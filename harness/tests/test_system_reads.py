"""The list of system paths that commands may read, and how it is turned into sandbox entries."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from crossguard_harness import system_reads
from crossguard_harness.base import HarnessError
from crossguard_harness.environment import local_timezone
from crossguard_harness.launch import build_session_environment
from crossguard_harness.paths import check_sandbox_entry, link_entry
from crossguard_harness.probe_session import planted_file
from crossguard_harness.profile import OS_FS, OsFsView, Platform
from crossguard_harness.system_reads import (
    SYSTEM_READS,
    SystemRead,
    agent_temp_reads,
    closed_path_entries,
    discover_system_reads,
)

Discover = Callable[..., tuple[str, ...]]
# No program needs these, or they hold what the machine keeps for itself or for other people.
NEVER = (
    "/",
    "/Applications",
    "/Library",
    "/System",
    "/System/Volumes",
    "/Users",
    "/Volumes",
    "/dev",
    "/etc",
    "/etc/shadow",
    "/etc/ssh",
    "/etc/ssl/private",
    "/home",
    "/media",
    "/mnt",
    "/opt",
    "/opt/homebrew",
    "/opt/homebrew/etc",
    "/opt/homebrew/var",
    "/private",
    "/private/etc",
    "/private/tmp",
    "/private/var",
    "/root",
    "/run",
    "/srv",
    "/tmp",
    "/var",
    "/var/lib",
    "/var/log",
)


@pytest.fixture
def discover(real_tmp: Path, monkeypatch: pytest.MonkeyPatch) -> Discover:
    """``discover(platform, *paths)``: the entries for a list of those paths below ``real_tmp``."""

    def make(
        platform: Platform, *paths: str, path_env: str = "", private: tuple[str, ...] = ()
    ) -> tuple[str, ...]:
        rows = tuple(SystemRead(str(real_tmp / path), "test") for path in paths)
        monkeypatch.setattr(system_reads, "SYSTEM_READS", {platform: rows})
        monkeypatch.setattr(system_reads, "_xcrun_cache", lambda: ())
        return discover_system_reads(
            platform=platform, path_env=path_env, private=private, view=OS_FS, agent="/x/agent"
        )

    return make


def _file(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x\n", encoding="utf-8")
    return path


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_every_entry_says_what_needs_it_and_none_opens_a_place_of_the_machine(
    platform: Platform,
) -> None:
    rows = SYSTEM_READS[platform]
    assert len({row.path for row in rows}) == len(rows)
    for row in rows:
        assert row.needed_by.strip(), row.path
        assert os.path.isabs(row.path) and not row.path.endswith("/")
        assert "*" not in os.path.dirname(row.path)
        if row.path in system_reads.LINK_ONLY:
            continue
        for path in NEVER:
            assert path != row.path and not path.startswith(row.path + "/"), (path, row.path)


@pytest.mark.skipif(sys.platform not in ("darwin", "linux"), reason="no sandbox here")
def test_no_place_of_the_machine_is_opened_on_this_one() -> None:
    """The same for the real paths behind the names, on the machine that runs the test."""
    platform: Platform = "darwin" if sys.platform == "darwin" else "linux"
    entries = discover_system_reads(platform=platform, path_env="", private=(), view=OS_FS)
    assert "/usr" in entries
    for path in NEVER:
        real = os.path.realpath(path)
        for entry in entries:
            assert entry != real and not real.startswith(entry + "/"), (path, entry)


def test_what_does_not_exist_is_left_out_and_a_star_stands_for_what_does(
    real_tmp: Path, discover: Discover
) -> None:
    for name in ("etc/java-17", "etc/java-21", "etc/other", "usr/bin/x"):
        _file(real_tmp / name)
    found = discover("linux", "etc/java-*", "etc/gone", "gone/x-*", "usr", "usr/bin")
    wanted = {str(real_tmp / name) for name in ("etc/java-17", "etc/java-21", "usr")}
    assert set(found) == {"/x/agent", *wanted}


def test_a_name_that_is_a_link_opens_its_target_and_on_macos_the_link_alone(
    real_tmp: Path, discover: Discover
) -> None:
    _file(real_tmp / "private/etc/hosts")
    _file(real_tmp / "private/etc/shadow")
    (real_tmp / "etc").symlink_to("private/etc")
    target = str(real_tmp / "private/etc/hosts")
    assert set(discover("linux", "etc/hosts")) == {"/x/agent", target}
    assert set(discover("darwin", "etc/hosts")) == {target, f"{real_tmp}/et[c]"}


def test_every_link_on_a_path_entry_is_opened_and_nothing_behind_it(
    real_tmp: Path, discover: Discover
) -> None:
    """``PATH`` leads through a link to a directory in which the next name is a link again."""
    _file(real_tmp / "store/v2/bin/tool")
    (real_tmp / "store/current").symlink_to("../store/v2")
    (real_tmp / "tools").symlink_to(real_tmp / "store/current/bin")
    entry = f"relative:{real_tmp}/tools:{real_tmp}/none"
    assert discover("linux", path_env=entry) == ("/x/agent",)
    assert set(discover("darwin", path_env=entry)) == {
        f"{real_tmp}/tool[s]",
        f"{real_tmp}/store/curren[t]",
    }


def test_a_link_inside_an_open_directory_needs_no_entry(real_tmp: Path, discover: Discover) -> None:
    _file(real_tmp / "usr/lib/x")
    (real_tmp / "usr/lib64").symlink_to("lib")
    (real_tmp / "lib64").symlink_to("usr/lib64")
    assert set(discover("darwin", "usr", "lib64")) == {f"{real_tmp}/usr", f"{real_tmp}/lib6[4]"}


def test_links_in_a_circle_end(real_tmp: Path, discover: Discover) -> None:
    (real_tmp / "a").symlink_to("b")
    (real_tmp / "b").symlink_to("a")
    found = discover("darwin", "a", path_env=f"{real_tmp}/a")
    assert set(found) == {f"{real_tmp}/[a]", f"{real_tmp}/[b]"}


def test_a_system_path_that_leads_into_a_home_stays_closed(
    real_tmp: Path, discover: Discover
) -> None:
    _file(real_tmp / "home/.ssh/id")
    (real_tmp / "etc").mkdir()
    (real_tmp / "etc/gitconfig").symlink_to(real_tmp / "home/.ssh/id")
    home = (str(real_tmp / "home"),)
    assert discover("linux", "etc/gitconfig", private=home) == ("/x/agent",)
    assert discover("darwin", "etc/gitconfig", private=home) == (f"{real_tmp}/etc/gitconfi[g]",)


def test_a_link_entry_is_exact_or_missing(real_tmp: Path) -> None:
    assert link_entry(f"{real_tmp}/current") == f"{real_tmp}/curren[t]"
    for name in ("tool-", "a*b", "a?b", "a[b]c", "br{ce"):
        assert link_entry(f"{real_tmp}/{name}") is None
    (real_tmp / "link").symlink_to(real_tmp)
    assert link_entry(f"{real_tmp}/link/x") is None
    for entry in (f"{real_tmp}/a[bc]", f"{real_tmp}/[a-z]", f"{real_tmp}/a[b]/c", "a[b]"):
        with pytest.raises(ValueError):
            check_sandbox_entry(entry)


def test_the_temp_files_of_the_agent(real_tmp: Path) -> None:
    """Per platform, for ``TMPDIR``, for the agent's own variable, and never in the harness home."""
    account, home = os.getuid(), str(real_tmp / "cgh")

    def found(platform: Platform, **environ: str) -> tuple[str, ...]:
        return agent_temp_reads(platform=platform, environ=environ, harness_home=home)

    def below(root: str, platform: str) -> set[str]:
        names = [f"claude-{account}", f"claude-host-{account}"]
        if platform == "linux":
            names += ["claude-http-*.sock", "claude-socks-*.sock"]
        return {os.path.join(os.path.realpath(root), name) for name in names}

    # On macOS the agent does not look at TMPDIR.
    assert set(found("darwin", TMPDIR=str(real_tmp))) == below("/tmp", "darwin")
    assert set(found("linux", TMPDIR=str(real_tmp))) == below(str(real_tmp), "linux")
    assert set(found("linux")) == below("/tmp", "linux")
    own = str(real_tmp / "own")
    assert set(found("darwin", CLAUDE_CODE_TMPDIR=own)) == below("/tmp", "darwin") | below(
        own, "darwin"
    )
    assert found("linux", TMPDIR=f"{home}/t") == ()


def test_path_entries_that_commands_cannot_read_are_named(real_tmp: Path) -> None:
    for name in ("open/bin", "closed/bin"):
        (real_tmp / name).mkdir(parents=True)
    (real_tmp / "link").symlink_to("open")
    entries = [str(real_tmp / name) for name in ("open/bin", "closed/bin", "link/bin", "gone")]
    path_env = ":".join([*entries, "relative", entries[1]])
    opened = [str(real_tmp / "open")]
    assert closed_path_entries(path_env, opened=opened, view=OS_FS) == (entries[1],)


def test_a_planted_file_is_readable_outside_every_opened_directory_and_goes_away(
    real_tmp: Path,
) -> None:
    for name in ("a", "b"):
        (real_tmp / name).mkdir()
    roots = [str(real_tmp / name) for name in ("missing", "a", "b")]
    with planted_file("t", opened=[roots[1]], directories=roots) as path:
        assert os.path.dirname(os.path.dirname(path)) == roots[2]
        assert Path(path).read_bytes()
        assert os.stat(path).st_mode & 0o777 == 0o644
    assert os.listdir(roots[2]) == []
    with (
        pytest.raises(HarnessError, match="no file can be planted"),
        planted_file("t", opened=[str(real_tmp)], directories=roots),
    ):
        pass


def test_the_time_zone_is_named_on_linux_only(
    real_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    zone = _file(real_tmp / "zoneinfo/America/New_York")
    link = real_tmp / "localtime"
    link.symlink_to(zone)
    monkeypatch.setattr(sys, "platform", "linux")
    assert local_timezone(str(link)) == "America/New_York"
    assert local_timezone(str(_file(real_tmp / "plain"))) is None
    monkeypatch.setattr("crossguard_harness.launch.local_timezone", lambda: "Europe/Berlin")
    given = build_session_environment({"TZ": "UTC"}, root_session="0" * 32).env
    assert given["TZ"] == "UTC"
    assert build_session_environment({}, root_session="0" * 32).env["TZ"] == "Europe/Berlin"
    monkeypatch.setattr(sys, "platform", "darwin")
    assert local_timezone(str(link)) is None


def test_read_link_answers_only_for_a_link(real_tmp: Path) -> None:
    (real_tmp / "link").symlink_to("x")
    assert OsFsView().read_link(str(real_tmp / "link")) == "x"
    assert OsFsView().read_link(str(real_tmp)) is None


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_the_reference_names_every_path_that_is_opened(platform: Platform) -> None:
    text = (Path(__file__).parent.parent / "REFERENCE.md").read_text(encoding="utf-8")
    for row in SYSTEM_READS[platform]:
        name = row.path.replace("/opt/homebrew/", "").replace("/home/linuxbrew/.linuxbrew/", "")
        assert f"`{name}`" in text, row.path
