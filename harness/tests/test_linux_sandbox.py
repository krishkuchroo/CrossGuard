"""The advice after a failed startup check on Linux; ``bwrap`` is a stand-in script here."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from crossguard_harness import linux_sandbox
from crossguard_harness.cli import EXIT_PROBES_FAILED, add_arguments, run
from crossguard_harness.linux_sandbox import sandbox_advice
from crossguard_harness.profile import Platform

if TYPE_CHECKING:
    from conftest import WiredFactory

Advise = Callable[..., str]


@pytest.fixture
def advise(real_tmp: Path) -> Advise:
    programs = real_tmp / "bin"
    programs.mkdir()

    def make(
        *,
        programs_there: tuple[str, ...] = ("bwrap", "socat"),
        starts: bool = False,
        switch: str = "1\n",
        container: bool = False,
    ) -> str:
        for name in programs_there:
            path = programs / name
            path.write_text(f"#!/bin/sh\nexit {0 if starts else 1}\n", encoding="utf-8")
            path.chmod(0o755)
        (real_tmp / "switch").write_text(switch, encoding="ascii")
        mark = real_tmp / "mark"
        if container:
            mark.touch()
        return "\n".join(
            sandbox_advice(
                {"PATH": str(programs)},
                str(real_tmp / "ws"),
                apparmor_switch=str(real_tmp / "switch"),
                container_marks=(str(mark),),
            )
        )

    return make


def test_missing_packages_are_named_by_package(advise: Advise) -> None:
    text = advise(programs_there=())
    assert "not found: bubblewrap, socat" in text
    assert "apt-get install bubblewrap socat" in text


def test_only_the_missing_package_is_named(advise: Advise) -> None:
    assert "not found: socat" in advise(programs_there=("bwrap",), starts=True)


def test_nothing_is_said_when_bubblewrap_starts(advise: Advise) -> None:
    assert advise(starts=True) == ""


def test_apparmor_gets_the_profile_for_the_one_program(
    advise: Advise, real_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(linux_sandbox, "BWRAP_PATH", str(real_tmp / "bin" / "bwrap"))
    text = advise()
    assert "/etc/apparmor.d/bwrap" in text
    assert "profile bwrap /usr/bin/bwrap flags=(unconfined) {" in text
    assert "systemctl reload apparmor" in text
    # The switch for the whole machine is never what we recommend.
    assert "sysctl" not in text


def test_a_bubblewrap_elsewhere_gets_no_profile(advise: Advise) -> None:
    text = advise()
    assert "it is not at /usr/bin/bwrap" in text
    assert "/etc/apparmor.d" not in text


def test_a_container_is_sent_to_the_reference(advise: Advise) -> None:
    text = advise(container=True)
    assert "In a container" in text
    assert "/etc/apparmor.d" not in text


def test_any_other_cause_gives_the_command_that_shows_it(advise: Advise) -> None:
    text = advise(switch="0\n")
    assert text.startswith("bubblewrap cannot start; to see why: ")
    assert "--unshare-net true" in text


@pytest.mark.parametrize(("platform", "shown"), [("linux", True), ("darwin", False)])
def test_init_prints_the_advice_after_a_failed_check_on_linux_only(
    wired: WiredFactory, git_workspace: str, platform: Platform, shown: bool
) -> None:
    setup = wired(platform=platform, fail={"control.python"})

    def advice(environ: Mapping[str, str], workspace: str) -> tuple[str, ...]:
        assert workspace == git_workspace
        return ("advice for this machine",)

    deps = replace(setup.deps, sandbox_advice=advice)
    parser = argparse.ArgumentParser(allow_abbrev=False)
    add_arguments(parser)
    args = parser.parse_args(["init", "--profile", "default", "--workspace", git_workspace])
    assert run(args, deps) == EXIT_PROBES_FAILED
    errors = setup.err.getvalue().splitlines()
    assert ("advice for this machine" in errors) is shown
    assert "no install record written" in errors
