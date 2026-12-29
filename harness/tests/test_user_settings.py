"""Entries of the person's own Claude Code settings that open what the harness closes."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from crossguard_harness.profile import Platform
from crossguard_harness.user_settings import opened_by_user


def _write(directory: Path, data: object) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "settings.json").write_text(json.dumps(data), encoding="utf-8")


def _found(home: Path, platform: Platform = "darwin", **environ: str) -> tuple[str, ...]:
    return opened_by_user(
        platform=platform, environ=environ, user_home=str(home), opened=["/usr", str(home / "ws")]
    )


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


@pytest.mark.parametrize(
    "text", ["", "[]", "{", '{"sandbox": 1}', '{"sandbox": {"filesystem": {"allowRead": "x"}}}']
)
def test_settings_of_another_shape_name_nothing(real_tmp: Path, text: str) -> None:
    os.mkdir(real_tmp / ".claude")
    (real_tmp / ".claude/settings.json").write_text(text, encoding="utf-8")
    assert _found(real_tmp) == ()
