"""Entries of the person's own Claude Code settings that open what the harness closes."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from crossguard_harness.profile import Platform
from crossguard_harness.user_settings import UserSettings, read_user_settings


def _write(directory: Path, data: object) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "settings.json").write_text(json.dumps(data), encoding="utf-8")


def _read(home: Path, platform: Platform = "darwin", **environ: str) -> UserSettings:
    return read_user_settings(
        platform=platform,
        environ=environ,
        user_home=str(home),
        workspace=str(home / "ws"),
        opened=["/usr", str(home / "ws")],
    )


def _found(home: Path, platform: Platform = "darwin", **environ: str) -> tuple[str, ...]:
    found = _read(home, platform, **environ)
    assert found.problem is None
    return found.opens


def test_only_entries_that_open_a_closed_place_are_named(real_tmp: Path) -> None:
    (real_tmp / "link").symlink_to("/usr")
    entries = [
        "/opt/x",
        "//srv/y/**",
        "~/notes",
        "./beside",
        "/var/*/z",
        "/",
        "/usr/share",
        "/usr/share/**",
        "~/ws/a",
        "~/link/lib",
        "/usr/*/x",
    ]
    _write(real_tmp / ".claude", {"sandbox": {"filesystem": {"allowRead": entries}}})
    assert _found(real_tmp) == tuple(entries[:6])


def test_a_place_that_may_be_written_counts_on_linux(real_tmp: Path) -> None:
    """There the sandbox leaves what may be written readable; on macOS it does not."""
    _write(
        real_tmp / ".claude",
        {
            "sandbox": {"filesystem": {"allowWrite": ["/opt/w"]}},
            "permissions": {"additionalDirectories": ["/opt/d"]},
        },
    )
    assert _found(real_tmp) == ()
    assert _found(real_tmp, "linux") == ("/opt/w", "/opt/d")


def test_the_directory_of_the_settings_can_be_another_one(real_tmp: Path) -> None:
    _write(real_tmp / "conf", {"sandbox": {"filesystem": {"allowRead": ["x"]}}})
    assert _found(real_tmp) == ()
    assert _found(real_tmp, CLAUDE_CONFIG_DIR=str(real_tmp / "conf")) == ("x",)


def test_an_edit_rule_counts_where_a_written_place_is_readable(real_tmp: Path) -> None:
    """Claude Code adds such a rule to what commands may write. ``/x`` begins at the settings."""
    rules = ["Edit(//opt/e/**)", "Edit(~/n)", "Edit(/beside)", "Edit(//usr/x)", "Edit(src/**)"]
    others = ["Edit", "Read(//opt/r/**)", "Bash(ls)", "Edit(../over)", "Edit(/usr/share)"]
    _write(real_tmp / ".claude", {"permissions": {"allow": [*rules, *others]}})
    assert _found(real_tmp) == ()
    assert _found(real_tmp, "linux") == (*rules[:3], "Edit(../over)", "Edit(/usr/share)")


def test_places_that_may_be_written_are_known_on_every_platform(real_tmp: Path) -> None:
    _write(
        real_tmp / ".claude",
        {
            "sandbox": {"filesystem": {"allowWrite": ["/opt/w", "/a\0b"]}},
            "permissions": {"additionalDirectories": ["~/d"], "allow": ["Edit(//opt/e/**)"]},
        },
    )
    for platform in ("darwin", "linux"):
        found = _read(real_tmp, platform)
        assert found.writes == ("/opt/w", str(real_tmp / "d"), "/opt/e")


def test_a_byte_order_mark_is_read_as_the_agent_does(real_tmp: Path) -> None:
    data = {"sandbox": {"filesystem": {"allowRead": ["/opt/x"]}}}
    (real_tmp / ".claude").mkdir()
    (real_tmp / ".claude/settings.json").write_text(json.dumps(data), encoding="utf-8-sig")
    assert _found(real_tmp) == ("/opt/x",)


def test_an_entry_that_is_no_path_is_named(real_tmp: Path) -> None:
    entries = ["/a\0b", "/a\ud800b"]
    _write(real_tmp / ".claude", {"sandbox": {"filesystem": {"allowRead": entries}}})
    assert _found(real_tmp) == tuple(entries)


@pytest.mark.parametrize(
    "text", ["", " \n", "{}", '{"sandbox": {}}', '{"permissions": {"allow": []}}']
)
def test_settings_without_such_a_list_open_nothing(real_tmp: Path, text: str) -> None:
    assert _read(real_tmp) == ((), (), None)
    os.mkdir(real_tmp / ".claude")
    (real_tmp / ".claude/settings.json").write_text(text, encoding="utf-8")
    assert _read(real_tmp) == ((), (), None)


@pytest.mark.parametrize(
    "content",
    [
        b"{",
        b"[]",
        b"\xff\xfe",
        b"[" * 200_000,
        b'// mine\n{"sandbox": {}}',
        b'{"sandbox": 1}',
        b'{"sandbox": {"filesystem": []}}',
        b'{"sandbox": {"filesystem": {"allowRead": "x"}}}',
        b'{"sandbox": {"filesystem": {"allowRead": ["/usr", 1]}}}',
        b'{"permissions": {"allow": {"a": 1}}}',
    ],
    ids=lambda content: repr(content[:40]),
)
def test_settings_that_are_not_understood_are_a_problem(real_tmp: Path, content: bytes) -> None:
    os.mkdir(real_tmp / ".claude")
    (real_tmp / ".claude/settings.json").write_bytes(content)
    assert _read(real_tmp).problem


@pytest.mark.skipif(os.getuid() == 0, reason="root reads every file")
def test_settings_that_cannot_be_read_are_a_problem(real_tmp: Path) -> None:
    _write(real_tmp / ".claude", {})
    (real_tmp / ".claude/settings.json").chmod(0)
    assert _read(real_tmp).problem
