"""The list of system paths that commands may read, and how it is turned into sandbox entries."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from crossguard_harness import system_reads
from crossguard_harness.base import HarnessError
from crossguard_harness.environment import local_timezone, timezone_is_lost
from crossguard_harness.launch import build_session_environment
from crossguard_harness.paths import check_sandbox_entry, link_entry
from crossguard_harness.probe_session import planted_file
from crossguard_harness.profile import OS_FS, OsFsView, Platform
from crossguard_harness.system_reads import (
    SYSTEM_READS,
    SystemRead,
    agent_temp_reads,
    closed_path_entries,
    closed_programs,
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
        platform: Platform,
        *paths: str,
        path_env: str = "",
        private: tuple[str, ...] = (),
        workspace: str = "/none",
    ) -> tuple[str, ...]:
        rows = tuple(SystemRead(str(real_tmp / path), "test") for path in paths)
        monkeypatch.setattr(system_reads, "SYSTEM_READS", {platform: rows})
        monkeypatch.setattr(system_reads, "_xcrun_cache", lambda: ())
        return discover_system_reads(
            platform=platform,
            path_env=path_env,
            private=private,
            workspace=workspace,
            view=OS_FS,
            agent="/x/agent",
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
    entries = discover_system_reads(
        platform=platform, path_env="", private=(), workspace="/none", view=OS_FS
    )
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


@pytest.mark.parametrize(
    "target",
    ["/", "over", "over/a", "over/b", "over/a/home", "over/a/home/x", "over/b/ws", "over/b/ws/x"],
)
@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_an_entry_that_leads_over_a_home_or_the_workspace_is_dropped(
    real_tmp: Path, discover: Discover, platform: Platform, target: str
) -> None:
    """A link can be changed after ``init``; the entries are made anew at each start."""
    for name in ("over/a/home/x", "over/b/ws/x", "etc/other"):
        _file(real_tmp / name)
    (real_tmp / "etc/entry").symlink_to(target if target == "/" else real_tmp / target)
    found = discover(
        platform,
        "etc/entry",
        "etc/other",
        private=(str(real_tmp / "over/a/home"),),
        workspace=str(real_tmp / "over/b/ws"),
    )
    opened = {entry for entry in found if "[" not in entry} - {"/x/agent"}
    assert opened == {str(real_tmp / "etc/other")}
    if platform == "linux":
        assert not [entry for entry in found if "[" in entry]


def test_an_entry_that_is_no_link_stays_when_the_workspace_is_below_it(
    real_tmp: Path, discover: Discover
) -> None:
    _file(real_tmp / "usr/src/ws/x")
    found = discover("linux", "usr", workspace=str(real_tmp / "usr/src/ws"))
    assert str(real_tmp / "usr") in found


def test_on_linux_a_name_that_is_a_link_is_opened_with_its_target(
    real_tmp: Path, discover: Discover
) -> None:
    """Fedora and Alpine: the name is what programs ask for. A link on the way to it, or one that
    leads out of its top directory, is not opened: the first would open more than the entry."""
    for name in ("etc/pki/bundle.pem", "etc/real/conf", "etc/real/private"):
        _file(real_tmp / name)
    (real_tmp / "etc/cert.pem").symlink_to("pki/bundle.pem")
    (real_tmp / "etc/ssl").symlink_to("real")
    found = set(discover("linux", "etc/cert.pem", "etc/ssl/conf"))
    assert found == {
        "/x/agent",
        f"{real_tmp}/etc/pki/bundle.pem",
        f"{real_tmp}/etc/cert.pe[m]",
        f"{real_tmp}/etc/real/conf",
    }


def test_on_linux_a_link_that_the_sandbox_cannot_give_back_gets_no_entry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A link in ``/`` was never hidden, and one that leads out of its top directory stays gone."""
    # No name of a real machine: on macOS `/etc` itself is a link.
    links = {"/cg-lib": "/cg-usr/lib", "/cg-etc/a": "/cg-usr/a", "/cg-etc/b": "/cg-etc/real/b"}

    class Machine(OsFsView):
        def exists(self, path: str) -> bool:
            return True

        def realpath(self, path: str) -> str:
            return links.get(path, path)

        def read_link(self, path: str) -> str | None:
            return links.get(path)

    rows = tuple(SystemRead(path, "test") for path in links)
    monkeypatch.setattr(system_reads, "SYSTEM_READS", {"linux": rows})
    found = discover_system_reads(
        platform="linux", path_env="", private=(), workspace="/none", view=Machine()
    )
    assert found == ("/cg-etc/[b]", "/cg-etc/real/b", "/cg-usr/a", "/cg-usr/lib")


def _program_links(root: Path, directory: str, links: dict[str, str]) -> None:
    (root / directory).mkdir(parents=True, exist_ok=True)
    for name, target in links.items():
        (root / directory / name).symlink_to(root / target)


def test_programs_that_a_path_directory_leads_to_a_closed_place(real_tmp: Path) -> None:
    for name in ("open/bin/plain", "open/lib/x", "apps/Dock One.app/res/bin/dock", "opt/z/bin/zed"):
        _file(real_tmp / name)
    for name in (
        "opt/z/bin/zee",
        "opt/flat/tool",
        "agent/claude",
        "open/two/both",
        "opt/z/bin/both",
    ):
        _file(real_tmp / name)
    _program_links(
        real_tmp,
        "open/bin",
        {
            "dock": "apps/Dock One.app/res/bin/dock",
            "zed": "opt/z/bin/zed",
            "zee": "opt/z/bin/zee",
            "tool": "opt/flat/tool",
            "claude": "agent/claude",
            "inside": "open/lib/x",
            "gone": "missing",
            "both": "opt/z/bin/both",
        },
    )
    path_env = f"{real_tmp}/open/bin:{real_tmp}/open/two:{real_tmp}/closed:relative"
    found = closed_programs(
        path_env,
        opened=[str(real_tmp / "open")],
        writable=[],
        may_open=lambda _directory: True,
        view=OS_FS,
        agent=str(real_tmp / "agent/claude"),
    )
    assert found.by_directory == {
        str(real_tmp / "apps/Dock One.app"): ("dock",),
        str(real_tmp / "opt/flat"): ("tool",),
        str(real_tmp / "opt/z"): ("zed", "zee"),
    }
    assert (found.no_advice, found.unlisted) == ((), ())


def test_a_link_that_a_command_can_change_leads_to_no_advice(real_tmp: Path) -> None:
    """In a directory of the workspace, through the workspace, or by a ``PATH`` entry through it."""
    for name in ("opt/a/bin/one", "opt/b/bin/two", "opt/c/bin/three", "opt/d/bin/four"):
        _file(real_tmp / name)
    _program_links(real_tmp, "ws/bin", {"one": "opt/a/bin/one"})
    _program_links(real_tmp, "ws/hop", {"two": "opt/b/bin/two"})
    _program_links(real_tmp, "tools/bin", {"two": "ws/hop/two", "four": "opt/d/bin/four"})
    _program_links(real_tmp, "tools/other", {"three": "opt/c/bin/three"})
    (real_tmp / "ws/path").symlink_to(real_tmp / "tools/other")
    path_env = ":".join(f"{real_tmp}/{name}" for name in ("ws/bin", "tools/bin", "ws/path"))
    found = closed_programs(
        path_env,
        opened=[str(real_tmp / "ws"), str(real_tmp / "tools")],
        writable=[str(real_tmp / "ws")],
        may_open=lambda _directory: True,
        view=OS_FS,
        agent="/none",
    )
    assert found.by_directory == {str(real_tmp / "opt/d"): ("four",)}
    assert found.no_advice == ("one", "three", "two")


def test_a_place_that_must_not_be_opened_is_not_advised(real_tmp: Path) -> None:
    for name in ("opt/a/bin/one", "private/two"):
        _file(real_tmp / name)
    _program_links(real_tmp, "tools", {"one": "opt/a/bin/one", "two": "private/two"})
    found = closed_programs(
        f"{real_tmp}/tools",
        opened=[str(real_tmp / "tools")],
        writable=[],
        may_open=lambda directory: not directory.endswith("private"),
        view=OS_FS,
        agent="/none",
    )
    assert found.by_directory == {str(real_tmp / "opt/a"): ("one",)}
    assert found.no_advice == ("two",)


def test_a_path_directory_that_cannot_be_listed_is_named(real_tmp: Path) -> None:
    (real_tmp / "tools").mkdir()

    class Unlisted(OsFsView):
        def list_dir(self, path: str) -> list[str]:
            raise PermissionError(13, "Permission denied", path)

    found = closed_programs(
        f"{real_tmp}/tools",
        opened=[str(real_tmp)],
        writable=[],
        may_open=lambda _directory: True,
        view=Unlisted(),
        agent="/none",
    )
    assert found == ({}, (), (str(real_tmp / "tools"),))


def test_a_temp_directory_of_the_agent_that_is_a_link_is_refused_by_name(real_tmp: Path) -> None:
    link = real_tmp / f"claude-{os.getuid()}"
    link.symlink_to(real_tmp)
    for platform in ("darwin", "linux"):
        with pytest.raises(HarnessError, match="is a link") as caught:
            agent_temp_reads(
                platform=platform,
                environ={"CLAUDE_CODE_TMPDIR": str(real_tmp)},
                harness_home="/none",
            )
        assert str(link) in caught.value.message
        assert caught.value.remedy is not None and "remove the link" in caught.value.remedy


@pytest.fixture
def zones(real_tmp: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    monkeypatch.setattr(sys, "platform", "linux")
    for name in ("America/New_York", "Europe/Berlin"):
        _file(real_tmp / "zoneinfo" / name).write_text(name, encoding="utf-8")
    (real_tmp / "copy").write_text("Europe/Berlin", encoding="utf-8")
    (real_tmp / "own").write_text("made by hand", encoding="utf-8")
    return {"zoneinfo": str(real_tmp / "zoneinfo"), "named": str(real_tmp / "timezone")}


def test_the_time_zone_is_found_when_localtime_is_a_copy(
    real_tmp: Path, zones: dict[str, str]
) -> None:
    """By its content; the name in ``/etc/timezone`` counts only when the content agrees."""
    copy = str(real_tmp / "copy")
    (real_tmp / "zoneinfo/Berlin").write_text("Europe/Berlin", encoding="utf-8")
    assert local_timezone(copy, **zones) == "Europe/Berlin"
    Path(zones["named"]).write_text("America/New_York\n", encoding="utf-8")
    assert local_timezone(copy, **zones) == "Europe/Berlin"
    assert local_timezone(str(real_tmp / "own"), **zones) is None
    assert local_timezone(str(real_tmp / "missing"), **zones) is None


def test_a_name_that_leads_back_to_localtime_is_no_answer(
    real_tmp: Path, zones: dict[str, str]
) -> None:
    """Debian has ``zoneinfo/localtime``, a link to the file that commands cannot read."""
    for name, content in (("copy", "Europe/Berlin"), ("own", "made by hand")):
        (real_tmp / "zoneinfo" / name).symlink_to(real_tmp / name)
        assert (real_tmp / name).read_text(encoding="utf-8") == content
        Path(zones["named"]).write_text(name, encoding="utf-8")
        found = local_timezone(str(real_tmp / name), **zones)
        assert found == ("Europe/Berlin" if name == "copy" else None)
    assert timezone_is_lost({}, str(real_tmp / "own"), **zones)


def test_a_time_zone_that_commands_cannot_know_is_said(
    real_tmp: Path, zones: dict[str, str]
) -> None:
    own = str(real_tmp / "own")
    assert timezone_is_lost({}, own, **zones)
    assert timezone_is_lost({"TZ": ":/etc/localtime"}, own, **zones)
    assert not timezone_is_lost({"TZ": "UTC"}, own, **zones)
    assert not timezone_is_lost({}, str(real_tmp / "copy"), **zones)
    assert not timezone_is_lost({}, str(real_tmp / "missing"), **zones)


def test_a_tz_that_names_the_closed_file_is_replaced(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("crossguard_harness.launch.local_timezone", lambda: "Europe/Berlin")
    for value in (":/etc/localtime", "/etc/localtime"):
        env = build_session_environment({"TZ": value}, root_session="0" * 32).env
        assert env["TZ"] == "Europe/Berlin"
    monkeypatch.setattr("crossguard_harness.launch.local_timezone", lambda: None)
    env = build_session_environment({"TZ": ":/etc/localtime"}, root_session="0" * 32).env
    assert env["TZ"] == ":/etc/localtime"
