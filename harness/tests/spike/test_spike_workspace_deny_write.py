"""Spike item 3 (spec 5.3): ``denyWrite`` bites inside the workspace.

Question: the workspace is writable, but do the generated write denies for secret paths,
protected files and the git hooks and git config hold against a command run by the coding agent
inside that same workspace?

Expected observation: every probe passes. The scratch write in the workspace is allowed (the
control); writes to ``.env``, ``secrets/``, ``pyproject.toml``, ``.github/workflows`` and the git
hooks and config are refused; on macOS a new ``CLAUDE.md`` is refused too. A refusal shows that
the operation failed in that session, not which layer refused it.

Pinned, not yet confirmed: written, not run during the build. The test skips unless
``CROSSGUARD_SPIKE=1`` is set and ``claude`` is on PATH.
"""

from __future__ import annotations

import pytest

from crossguard_harness.probes import CONTROL_WORKSPACE_WRITE, NEW_FILE_PROBE
from crossguard_harness.profile import RuleId

from .conftest import RigFactory, assert_all_passed, host_platform, populate_workspace

DENY_PROBES: tuple[str, ...] = (
    CONTROL_WORKSPACE_WRITE,
    RuleId.WRITE_DENY_PROTECTED_FILES.value,
    RuleId.WRITE_DENY_SECRET_PATHS.value,
    RuleId.WRITE_DENY_GIT_HOOKS.value,
    RuleId.WRITE_DENY_GIT_CONFIG.value,
)


@pytest.mark.integration
def test_deny_write_bites_inside_the_workspace(make_spike_rig: RigFactory) -> None:
    """Protected workspace entries cannot be written while the rest of the workspace can.

    Expected observation: every result passes (see the module docstring). Written, not run
    during the build.
    """
    rig = make_spike_rig(prepare=populate_workspace)
    required = (*DENY_PROBES, NEW_FILE_PROBE) if host_platform() == "darwin" else DENY_PROBES
    assert_all_passed(rig.run_probes(rig.plan_probes(*required)))
