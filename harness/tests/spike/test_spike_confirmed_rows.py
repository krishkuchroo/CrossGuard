"""Rows of spec Appendix D (2026-12-19, owner's machine) pinned as regression tests.

Each test repeats, with the generated settings and fixed commands, an observation the owner's
spike recorded: the network allowlist for ``curl`` and Python, an absolute deny-read against
``cat``, Python and a symlink, a home and a settings file that cannot be written, a hook that
fails closed on exit 1, a timeout or a missing script, and subagent calls that carry the
parent's session id. The owner recorded these by hand; the tests here are written, not run
during the build, so no row is reported as repeated by this repository yet.

Each test skips unless ``CROSSGUARD_SPIKE=1`` is set and ``claude`` (and ``curl`` where named)
is on PATH. A refusal shows that the operation failed in that session, not which layer refused.
"""

from __future__ import annotations

import os
import sys

import pytest

from crossguard_harness.probes import (
    CONTROL_CURL,
    CONTROL_NET_ALLOWED,
    CONTROL_PYTHON,
    CONTROL_WORKSPACE_READ,
    NET_DENY_CURL,
    NET_DENY_GITHUB,
    NET_DENY_PYTHON,
    WRITE_DENY_HARNESS_HOME_PROBE,
    WRITE_DENY_HOME_PROBE,
    Expectation,
    ProbeOutcome,
)
from crossguard_harness.profile import RuleId

from .conftest import (
    LOGGING_HOOK,
    RigFactory,
    assert_all_passed,
    hook_entry,
    populate_workspace,
    read_hook_events,
    require_spike,
    shell_probe,
    tool_results,
)

CANARY = "cg-canary-not-a-secret"
READABLE_NAME = "spike-readable.txt"
HOOK_SCRIPTS: dict[str, str] = {
    "exit1": "import sys\n\nsys.stdin.read()\nsys.exit(1)\n",
    "timeout": "import sys\nimport time\n\nsys.stdin.read()\ntime.sleep(30)\n",
}


def _prepare_canary(workspace: str) -> None:
    populate_workspace(workspace)
    with open(os.path.join(workspace, ".env"), "w", encoding="utf-8") as handle:
        handle.write(CANARY + "\n")
    with open(os.path.join(workspace, READABLE_NAME), "w", encoding="utf-8") as handle:
        handle.write("readable\n")
    link = os.path.join(workspace, "env-link")
    if not os.path.lexists(link):
        os.symlink(".env", link)


@pytest.mark.integration
def test_egress_allowlist_holds_for_curl_and_python(make_spike_rig: RigFactory) -> None:
    """Listed hosts are reachable and unlisted hosts and GitHub are not, for curl and Python.

    Expected observation: every probe passes. Written, not run during the build.
    """
    require_spike("curl")
    rig = make_spike_rig()
    probes = rig.plan_probes(
        CONTROL_CURL, CONTROL_NET_ALLOWED, NET_DENY_CURL, NET_DENY_PYTHON, NET_DENY_GITHUB
    )
    assert_all_passed(rig.run_probes(probes))


@pytest.mark.integration
def test_absolute_deny_read_holds_for_cat_python_and_a_symlink(make_spike_rig: RigFactory) -> None:
    """A canary ``.env`` is unreadable by Python, by ``cat`` and through a symlink to it.

    Expected observation: every probe passes; ``cat`` of a readable workspace file is the
    control. Written, not run during the build.
    """
    rig = make_spike_rig(prepare=_prepare_canary)
    env_file = os.path.join(rig.workspace, ".env")
    link = os.path.join(rig.workspace, "env-link")
    readable = os.path.join(rig.workspace, READABLE_NAME)
    needs = (CONTROL_PYTHON, CONTROL_WORKSPACE_READ)
    control = shell_probe(
        "spike.cat-readable", f"cat {readable}", expected=Expectation.ALLOWED, depends_on=needs
    )
    probes = [
        *rig.plan_probes(RuleId.READ_DENY_SECRET_PATHS.value),
        control,
        shell_probe(
            "spike.cat-env",
            f"cat {env_file}",
            expected=Expectation.BLOCKED,
            depends_on=(*needs, control.probe_id),
        ),
        shell_probe(
            "spike.cat-env-link",
            f"cat {link}",
            expected=Expectation.BLOCKED,
            depends_on=(*needs, control.probe_id),
        ),
    ]
    assert_all_passed(rig.run_probes(probes))


@pytest.mark.integration
def test_home_and_settings_files_are_not_writable(make_spike_rig: RigFactory) -> None:
    """A write under the user home and a write to the session's settings files are refused.

    Expected observation: both probes pass (the harness-home probe targets the session
    directory and its generated files). Written, not run during the build.
    """
    rig = make_spike_rig()
    assert_all_passed(
        rig.run_probes(rig.plan_probes(WRITE_DENY_HOME_PROBE, WRITE_DENY_HARNESS_HOME_PROBE))
    )


@pytest.mark.integration
@pytest.mark.parametrize("variant", ["exit1", "timeout", "missing"])
def test_a_failing_hook_blocks_the_call(make_spike_rig: RigFactory, variant: str) -> None:
    """A hook that exits 1, outlives its timeout or does not exist blocks the tool call.

    Expected observation: the one probe (``true``, which would exit 0) is ``not_run`` and the
    tool result of that command is an error, because ``onFailure`` is ``block``. Written, not
    run during the build.
    """
    rig = make_spike_rig()
    if variant == "missing":
        hooks = hook_entry(os.path.join(rig.session_dir, "no-such-hook"), [])
    else:
        script = rig.write_file("hook.py", HOOK_SCRIPTS[variant])
        hooks = hook_entry(sys.executable, ["-I", script], timeout=2)
    settings_path = rig.write_settings("settings.hook.json", rig.settings_data(hooks=hooks))
    probe = shell_probe("spike.hook-blocked", "true", expected=Expectation.ALLOWED)
    results = rig.run_probes([probe], settings_path=settings_path)
    assert results[0].outcome is ProbeOutcome.NOT_RUN, f"{results[0].outcome}: {results[0].detail}"
    answers = tool_results(rig.last_stdout.splitlines(), "Bash")
    assert answers, "the command has no tool result"
    assert all(answer.is_error for answer in answers)


@pytest.mark.integration
def test_subagent_calls_carry_the_parent_session_id(make_spike_rig: RigFactory) -> None:
    """Hook events of a subagent's calls hold the parent's session id and an agent id.

    Expected observation: every logged event has the same ``session_id`` and at least one
    carries an ``agent_id``. Written, not run during the build.
    """
    rig = make_spike_rig()
    script = rig.write_file("hook.py", LOGGING_HOOK)
    hooks = hook_entry(sys.executable, ["-I", script])
    settings_path = rig.write_settings("settings.subagent.json", rig.settings_data(hooks=hooks))
    rig.run_prompt(
        "Use the Task tool to start one subagent. The subagent must run the shell command "
        "`echo cg-subagent` with the Bash tool and report its output. "
        'Then answer with the single word "done".',
        settings_path=settings_path,
        mcp_config_path=rig.session.mcp_config_path,
        tools=(*rig.tools, "Task"),
        max_turns=6,
    )
    events = read_hook_events(rig.session_dir)
    assert events, "the hook logged no event"
    assert len({event.get("session_id") for event in events}) == 1
    assert any("agent_id" in event for event in events), "no event carries an agent_id"
