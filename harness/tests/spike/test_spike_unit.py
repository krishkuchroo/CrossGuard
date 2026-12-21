"""Unit counterparts of the spike regressions; these run in CI and start no session.

Each test asserts, without a session, a key of the generated settings or a probe of the plan
that one spike item of spec 5.3 relies on. Passing here says the generator emits the key; what
a real session does with it is the question the integration-marked modules in this directory
are written to answer, and none of them has been run.
"""

from __future__ import annotations

import os

import pytest

from crossguard_harness.probes import (
    CONTROL_TOOLCHAIN_READ,
    CONTROL_WORKSPACE_READ,
    READ_DENY_HOME_PROBE,
)
from crossguard_harness.profile import Platform

from .conftest import SPIKE_VAR, UnitProfileFactory, require_spike

PLATFORMS: tuple[Platform, ...] = ("darwin", "linux")


@pytest.mark.parametrize("platform", PLATFORMS)
def test_item1_home_is_denied_with_listed_exceptions(
    unit_profile: UnitProfileFactory, platform: Platform
) -> None:
    unit = unit_profile(platform)
    filesystem = unit.settings.sandbox.filesystem
    assert unit.user_home in filesystem.deny_read
    assert unit.workspace in filesystem.allow_read
    assert os.path.join(unit.user_home, ".gitconfig") in filesystem.allow_read
    ids = unit.probe_ids()
    assert CONTROL_WORKSPACE_READ in ids
    assert CONTROL_TOOLCHAIN_READ in ids
    assert unit.user_home in unit.probe(READ_DENY_HOME_PROBE).targets


def test_the_gate_skips_without_the_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(SPIKE_VAR, raising=False)
    with pytest.raises(pytest.skip.Exception, match=SPIKE_VAR):
        require_spike()
