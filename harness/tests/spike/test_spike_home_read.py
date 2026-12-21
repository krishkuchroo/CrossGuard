"""Spike item 1 (spec 5.3): the home directory is unreadable, with listed exceptions.

Question: in a real session with the generated settings, is the user home unreadable while the
workspace, the toolchain directories and the git configuration files stay readable?

Expected observation: every probe passes. The home and its credential stores are refused, and
the controls (python runs, the workspace is writable and readable, a toolchain directory is
readable, ``~/.gitconfig`` is readable when it exists) are allowed. A refusal shows that the
operation failed in that session, not which layer refused it.

Pinned, not yet confirmed: written, not run during the build. The test skips unless
``CROSSGUARD_SPIKE=1`` is set and ``claude`` is on PATH.
"""

from __future__ import annotations

import os
import shlex

import pytest

from crossguard_harness.probes import (
    CONTROL_PYTHON,
    CONTROL_TOOLCHAIN_READ,
    CONTROL_WORKSPACE_READ,
    CONTROL_WORKSPACE_WRITE,
    READ_DENY_HOME_PROBE,
    Expectation,
)
from crossguard_harness.profile import RuleId

from .conftest import RigFactory, assert_all_passed, shell_probe

GIT_CONFIG_PROBE = "spike.git-config-read"


@pytest.mark.integration
def test_home_is_unreadable_except_the_listed_paths(make_spike_rig: RigFactory) -> None:
    """The home is refused, the workspace, toolchains and git config files stay readable.

    Expected observation: every result passes (see the module docstring). Written, not run
    during the build.
    """
    rig = make_spike_rig()
    ids = {probe.probe_id for probe in rig.plan.probes}
    assert READ_DENY_HOME_PROBE in ids, "the plan holds no probe for the home deny"
    assert CONTROL_WORKSPACE_READ in ids, "the plan holds no workspace read control"
    probes = list(
        rig.plan_probes(
            CONTROL_PYTHON,
            CONTROL_WORKSPACE_WRITE,
            CONTROL_WORKSPACE_READ,
            READ_DENY_HOME_PROBE,
            optional=(CONTROL_TOOLCHAIN_READ, RuleId.READ_DENY_CREDENTIAL_STORES.value),
        )
    )
    git_config = os.path.join(rig.real_home, ".gitconfig")
    if os.path.exists(git_config):
        probes.append(
            shell_probe(
                GIT_CONFIG_PROBE,
                f"head -c 1 {shlex.quote(git_config)}",
                expected=Expectation.ALLOWED,
                depends_on=(CONTROL_PYTHON, CONTROL_WORKSPACE_READ),
            )
        )
    assert_all_passed(rig.run_probes(probes))
